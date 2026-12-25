
package com.packetanalyzer;

import java.time.LocalDateTime;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import org.pcap4j.core.PacketListener;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.IpPacket;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

public class LiveCaptureService {

    public static class PacketInfo {

        public String sourceIP;
        public String destinationIP;
        public String protocol;
        public String application;
        public int sourcePort;
        public int destinationPort;
        public int size;
        public String captureTime;

        public PacketInfo(
                String sourceIP,
                String destinationIP,
                String protocol,
                String application,
                int sourcePort,
                int destinationPort,
                int size,
                String captureTime) {

            this.sourceIP = sourceIP;
            this.destinationIP = destinationIP;
            this.protocol = protocol;
            this.application = application;
            this.sourcePort = sourcePort;
            this.destinationPort = destinationPort;
            this.size = size;
            this.captureTime = captureTime;
        }
    }

    private final AtomicBoolean running = new AtomicBoolean(false);

    private volatile PcapHandle handle;
    private Thread captureThread;

    public static List<PcapNetworkInterface> getDevices()
            throws PcapNativeException {

        return Pcaps.findAllDevs();
    }

    public void startCapture(
            PcapNetworkInterface device,
            Consumer<PacketInfo> packetListener,
            Consumer<String> errorListener) {

        if (device == null) {
            errorListener.accept("Please select a network interface.");
            return;
        }

        if (!running.compareAndSet(false, true)) {
            return;
        }

        captureThread = new Thread(() -> {

            try {

                handle = device.openLive(
                        65536,
                        PcapNetworkInterface.PromiscuousMode.PROMISCUOUS,
                        1000
                );

                PacketListener listener =
                        new PacketListener() {

                    @Override
                    public void gotPacket(
                            org.pcap4j.packet.Packet packet) {

                        if (!running.get()) {
                            return;
                        }

                        try {
                            PacketInfo info = parsePacket(packet);

                            if (info != null && running.get()) {
                                packetListener.accept(info);
                            }

                        } catch (Exception e) {
                            // Ignore individual packet parsing errors.
                        }
                    }
                };

                handle.loop(-1, listener);

            } catch (Exception e) {

                if (running.get()) {

                    String message = e.getMessage();

                    errorListener.accept(
                            message == null ? e.toString() : message
                    );
                }

            } finally {

                running.set(false);

                PcapHandle currentHandle = handle;
                handle = null;

                if (currentHandle != null && currentHandle.isOpen()) {
                    currentHandle.close();
                }
            }

        }, "Live-Packet-Capture");

        captureThread.setDaemon(true);
        captureThread.start();
    }

    private PacketInfo parsePacket(
            org.pcap4j.packet.Packet packet) {

        String sourceIP = "N/A";
        String destinationIP = "N/A";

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

            application = SniExtractor.classify(
                    "", sourcePort, destinationPort, 6
            );

        } else if (udpPacket != null) {

            protocol = "UDP";

            sourcePort = udpPacket.getHeader()
                    .getSrcPort().valueAsInt();

            destinationPort = udpPacket.getHeader()
                    .getDstPort().valueAsInt();

            application = SniExtractor.classify(
                    "", sourcePort, destinationPort, 17
            );
        }

        return new PacketInfo(
                sourceIP,
                destinationIP,
                protocol,
                application,
                sourcePort,
                destinationPort,
                packet.length(),
                LocalDateTime.now().toString()
        );
    }

    public void stopCapture() {

        running.set(false);

        PcapHandle currentHandle = handle;

        if (currentHandle != null && currentHandle.isOpen()) {

            try {
                currentHandle.breakLoop();
            } catch (Exception ignored) {
            }
        }
    }

    public boolean isRunning() {
        return running.get();
    }
}
