
package com.packetanalyzer;

import java.io.IOException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.Optional;
import java.util.Scanner;
import java.util.TreeMap;
import java.util.concurrent.atomic.LongAdder;

public class Main {

    private static final DateTimeFormatter TIME =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
        .withZone(ZoneId.systemDefault());

    private static void usage() {
        System.out.println("Usage: java -jar packet-analyzer.jar <input.pcap> [max_packets] [--block-domain=domain] [--block-port=port] [--block-ip=ip] [--block-app=APP]");
    }

    private static void print(Packet p, int no, String app,
                              String domain, String action, String reason) {

        System.out.println("\n========== Packet #" + no + " ==========");
        System.out.printf("Time: %s.%06d%n",
            TIME.format(Instant.ofEpochSecond(p.timestampSeconds)),
            p.timestampMicros);

        System.out.println("\n[Ethernet]\n  Source MAC:      " + p.sourceMac
            + "\n  Destination MAC: " + p.destinationMac
            + String.format("%n  EtherType:       0x%04x", p.etherType));

        if (p.hasIp)
            System.out.println("\n[IPv4]\n  Source IP:       " + p.sourceIp
                + "\n  Destination IP:  " + p.destinationIp
                + "\n  Protocol:        " + p.protocolName()
                + "\n  TTL:             " + p.ttl);

        if (p.hasTcp)
            System.out.println("\n[TCP]\n  Source Port:      " + p.sourcePort
                + "\n  Destination Port: " + p.destinationPort
                + "\n  Sequence Number:  " + p.sequenceNumber
                + "\n  Ack Number:       " + p.acknowledgementNumber
                + "\n  Flags:            " + p.tcpFlagsText());

        if (p.hasUdp)
            System.out.println("\n[UDP]\n  Source Port:      " + p.sourcePort
                + "\n  Destination Port: " + p.destinationPort);

        System.out.println("\n[DPI]\n  Application: " + app
            + "\n  Domain/SNI:  " + (domain.isBlank() ? "Not detected" : domain)
            + "\n  Action:      " + action
            + (reason == null ? "" : " (blocked by " + reason + ")"));

        if (p.payloadLength > 0) {
            byte[] b = p.payload();
            System.out.println("\n[Payload]\n  Length: " + b.length + " bytes");
            System.out.print("  Preview: ");

            for (int i = 0; i < Math.min(32, b.length); i++)
                System.out.printf("%02x ", b[i] & 255);

            if (b.length > 32) System.out.print("...");
            System.out.println();
        }
    }

    private static void offlineAnalysis(String[] args) {

        if (args.length < 1) {
            usage();
            return;
        }

        String filename = args[0];
        int max = -1;
        int start = 1;

        if (start < args.length && !args[start].startsWith("--")) {
            try {
                max = Integer.parseInt(args[start++]);
            } catch (NumberFormatException e) {
                System.err.println("Invalid max_packets value");
                return;
            }
        }

        RuleManager rules = new RuleManager();

        try {
            for (int i = start; i < args.length; i++) {
                String a = args[i];

                if (a.startsWith("--block-domain="))
                    rules.blockDomain(a.substring(15));
                else if (a.startsWith("--block-ip="))
                    rules.blockIp(a.substring(11));
                else if (a.startsWith("--block-port="))
                    rules.blockPort(Integer.parseInt(a.substring(13)));
                else if (a.startsWith("--block-app="))
                    rules.blockApp(a.substring(12));
                else {
                    System.err.println("Unknown option: " + a);
                    usage();
                    return;
                }
            }
        } catch (Exception e) {
            System.err.println("Invalid blocking rule: " + e.getMessage());
            return;
        }

        LongAdder totalBytes = new LongAdder();
        LongAdder tcp = new LongAdder();
        LongAdder udp = new LongAdder();
        LongAdder other = new LongAdder();
        LongAdder dropped = new LongAdder();
        LongAdder forwarded = new LongAdder();
        LongAdder errors = new LongAdder();

        Map<String, LongAdder> apps = new TreeMap<>();
        ConnectionTracker tracker = new ConnectionTracker();
        int count = 0;

        System.out.println("====================================");
        System.out.println("     Packet Analyzer - Java v1.0");
        System.out.println("====================================");

        try (PcapReader reader = new PcapReader(filename)) {

            System.out.println("Opened PCAP: " + filename
                + " (version " + reader.versionMajor + "." + reader.versionMinor + ")");

            System.out.println("--- Reading packets ---");

            Packet p;

            while ((p = reader.next()) != null) {

                count++;

                if (!PacketParser.parse(p)) {
                    System.err.println("Warning: Failed to parse packet #" + count);
                    errors.increment();

                    if (max > 0 && count >= max) break;
                    continue;
                }

                totalBytes.add(p.data.length);

                if (p.protocol == 6) tcp.increment();
                else if (p.protocol == 17) udp.increment();
                else other.increment();

                String domain = "";
                byte[] payload = p.payload();

                Optional<String> found = Optional.empty();

                if (p.hasTcp) {
                    found = SniExtractor.extractSni(payload);

                    if (found.isEmpty())
                        found = SniExtractor.extractHttpHost(payload);
                }

                domain = found.orElse("");

                String app = SniExtractor.classify(
                    domain, p.sourcePort, p.destinationPort, p.protocol);

                ConnectionTracker.Flow flow = tracker.update(p);

                if (!domain.isBlank()) {
                    flow.domain = domain;
                    flow.application = app;
                }

                String reason = rules.reason(p, app, domain);
                boolean block = reason != null;

                flow.blocked |= block;

                if (block) dropped.increment();
                else forwarded.increment();

                apps.computeIfAbsent(app, k -> new LongAdder()).increment();

                print(p, count, app, domain,
                    block ? "DROP" : "FORWARD", reason);

                if (max > 0 && count >= max) {
                    System.out.println("\n(Stopped after " + max + " packets)");
                    break;
                }
            }

            System.out.println("\n====================================");
            System.out.println("Summary:");
            System.out.println("  Total packets read: " + count);
            System.out.println("  Parse errors:       " + errors.sum());
            System.out.println("  TCP packets:        " + tcp.sum());
            System.out.println("  UDP packets:        " + udp.sum());
            System.out.println("  Other packets:      " + other.sum());
            System.out.println("  Total bytes:        " + totalBytes.sum());
            System.out.println("  Forwarded:          " + forwarded.sum());
            System.out.println("  Dropped:            " + dropped.sum());
            System.out.println("  Active flows:       " + tracker.size());
            System.out.println("====================================");

            System.out.println("Application distribution:");

            apps.forEach((k, v) ->
                System.out.println("  " + k + ": " + v.sum() + " packets"));

            if (dropped.sum() > 0)
                System.out.println("Note: DROP is an analysis decision; this offline PCAP reader does not block live network traffic.");

        } catch (IOException e) {
            System.err.println("PCAP error: " + e.getMessage());
        }
    }

    private static void showMenu() {

        Scanner scanner = new Scanner(System.in);

        while (true) {

            System.out.println("\n====================================");
            System.out.println("       PACKET ANALYZER");
            System.out.println("====================================");
            System.out.println("1. Offline PCAP Analysis");
            System.out.println("2. Live Packet Capture");
            System.out.println("3. Exit");
            System.out.print("\nEnter your choice: ");

            String choice = scanner.nextLine().trim();

            switch (choice) {

                case "1":
                    System.out.print("Enter PCAP file path: ");
                    String filename = scanner.nextLine().trim();

                    if (filename.isEmpty()) {
                        System.out.println("File path cannot be empty.");
                        break;
                    }

                    offlineAnalysis(new String[]{filename});
                    break;

                case "2":
                    LivePacketCapture.startCapture();
                    break;

                case "3":
                    System.out.println("Exiting Packet Analyzer...");
                    return;

                default:
                    System.out.println("Invalid choice. Try again.");
            }
        }
    }

    public static void main(String[] args) {

        if (args.length > 0) {
            offlineAnalysis(args);
        } else {
            showMenu();
        }
    }
}
