package com.packetanalyzer;

import org.pcap4j.core.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Scanner;

import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.IpPacket;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
public class LivePacketCapture {

    private static long packetCount = 0;

    private static final DateTimeFormatter TIME =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public static void startCapture() {

        Scanner scanner = new Scanner(System.in);

        try {

            List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

            if (devices == null || devices.isEmpty()) {
                System.out.println("No network interfaces found!");
                return;
            }

            System.out.println("\n===== AVAILABLE NETWORK INTERFACES =====");

            for (int i = 0; i < devices.size(); i++) {

                PcapNetworkInterface device = devices.get(i);

                System.out.println("\n[" + i + "] " + device.getName());
                System.out.println("Description: " + device.getDescription());
                System.out.println("Addresses: " + device.getAddresses());
            }

            System.out.print("\nSelect interface number: ");

            int choice = scanner.nextInt();

            if (choice < 0 || choice >= devices.size()) {
                System.out.println("Invalid selection!");
                return;
            }

            PcapNetworkInterface selectedDevice = devices.get(choice);

            System.out.println("\nSelected: " + selectedDevice.getDescription());

            PcapHandle handle = selectedDevice.openLive(
                65536,
                PcapNetworkInterface.PromiscuousMode.PROMISCUOUS,
                1000
            );

            packetCount = 0;

            System.out.println("\n====================================");
            System.out.println("     LIVE PACKET CAPTURE STARTED");
            System.out.println("====================================");
            System.out.println("Press CTRL + C to stop.\n");

            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try {
                    if (handle.isOpen()) {
                        handle.breakLoop();
                        handle.close();
                    }
                } catch (Exception e) {
                    System.out.println("Capture stopped.");
                }
            }));

            handle.loop(-1, (org.pcap4j.packet.Packet packet) -> {

                packetCount++;

                String sourceIP = "Not available";
                String destinationIP = "Not available";

                int sourcePort = 0;
                int destinationPort = 0;

                String protocol = "OTHER";
                String application = "UNKNOWN";

                IpPacket ipPacket = packet.get(IpPacket.class);

                if (ipPacket != null) {

                    sourceIP = ipPacket.getHeader()
                        .getSrcAddr().getHostAddress();

                    destinationIP = ipPacket.getHeader()
                        .getDstAddr().getHostAddress();
                }

                TcpPacket tcpPacket = packet.get(TcpPacket.class);
                UdpPacket udpPacket = packet.get(UdpPacket.class);

                if (tcpPacket != null) {

                    protocol = "TCP";

                    sourcePort = tcpPacket.getHeader()
                        .getSrcPort().valueAsInt();

                    destinationPort = tcpPacket.getHeader()
                        .getDstPort().valueAsInt();

                } else if (udpPacket != null) {

                    protocol = "UDP";

                    sourcePort = udpPacket.getHeader()
                        .getSrcPort().valueAsInt();

                    destinationPort = udpPacket.getHeader()
                        .getDstPort().valueAsInt();
                }

                if (protocol.equals("TCP"))
                    application = SniExtractor.classify(
                        "", sourcePort, destinationPort, 6);

                else if (protocol.equals("UDP"))
                    application = SniExtractor.classify(
                        "", sourcePort, destinationPort, 17);

                System.out.println("\n========== PACKET #" + packetCount + " ==========");

                System.out.println("\nSource IP:        " + sourceIP);
                System.out.println("Source Port:      " +
                    (sourcePort == 0 ? "N/A" : sourcePort));

                System.out.println("Protocol:         " + protocol);

                System.out.println("Destination IP:   " + destinationIP);
                System.out.println("Destination Port: " +
                    (destinationPort == 0 ? "N/A" : destinationPort));

                System.out.println("\nApplication:      " + application);
                System.out.println("Packet Size:      " + packet.length() + " Bytes");

                System.out.println("Capture Time:     " +
                    LocalDateTime.now().format(TIME));

                System.out.println("====================================");
            });

            handle.close();

        } catch (Exception e) {

            System.out.println("\nCapture Error: " + e);
        }
    }
}