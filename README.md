# Network Packet Analyzer & DPI Engine — Java Edition

A Java-based Network Packet Analyzer and Deep Packet Inspection (DPI) Engine designed to analyze offline PCAP files and capture live network packets.

The project provides packet-level inspection, application classification, connection tracking, configurable filtering rules, and a graphical dashboard for network monitoring.

## Features

### 1. Offline PCAP Analysis
- Reads classic Ethernet PCAP files.
- Parses Ethernet, IPv4, TCP and UDP headers.
- Extracts TLS ClientHello SNI and HTTP Host when available.
- Classifies common network applications.
- Displays packet-level details and aggregate statistics.
- Supports packet limits during analysis.

### 2. Live Packet Capture
- Captures live network packets using Pcap4J.
- Uses Npcap on Windows for network interface access.
- Supports selecting an available network interface.
- Provides Start and Stop Capture controls.
- Displays packet information during capture.

### 3. Deep Packet Inspection (DPI)
- TLS SNI extraction from supported packet payloads.
- HTTP Host extraction.
- Application classification.
- Protocol and port inspection.

### 4. Filtering Rules
Supports configurable offline analysis rules:

- IP Address Blocking
- Port Blocking
- Application Blocking
- Domain Blocking
- Wildcard domain rules

**Note:** DROP represents an offline analysis decision. The application does not modify firewall rules or block actual network traffic.

### 5. Connection Tracking
- Tracks bidirectional network flows.
- Maintains connection statistics.
- Records application and domain information when available.

### 6. Graphical User Interface
- Java Swing-based dashboard.
- Live packet monitoring table.
- Packet details panel.
- Network statistics.
- Start, Stop and Refresh controls.

## Technologies Used

| Technology | Purpose |
|---|---|
| Java 17 | Core programming language |
| Java Swing | Desktop GUI |
| Pcap4J | Live packet capture API |
| Npcap | Windows packet capture support |
| Maven | Dependency and build management |
| TCP/IP | Network communication protocols |
| PCAP | Offline packet capture format |

## Requirements

- JDK 17 or later
- Maven 3.8+
- Windows with Npcap installed for live capture
- Pcap4J dependencies configured through Maven
- A network interface for live packet capture
- An Ethernet `.pcap` file for offline analysis

## Build

```bash
mvn clean package
```

## Run Offline Analyzer

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.Main" -Dexec.args="samples/test_dpi.pcap"
```

Analyze only the first 10 packets:

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.Main" -Dexec.args="samples/test_dpi.pcap 10"
```

## Run with Filtering Rules

Block an application:

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.Main" -Dexec.args="samples/test_dpi.pcap --block-app=HTTPS/TLS"
```

Block a port:

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.Main" -Dexec.args="samples/test_dpi.pcap --block-port=443"
```

Block an IP address:

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.Main" -Dexec.args="samples/test_dpi.pcap --block-ip=192.168.1.50"
```

Block a domain:

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.Main" -Dexec.args="samples/test_dpi.pcap --block-domain=www.tiktok.com"
```

## Run Graphical Dashboard

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.PacketAnalyzerGUI"
```

For live capture, select the appropriate network interface and use the Start Capture button.

## Project Structure

```text
PacketAnalyzer-Java/
│
├── samples/
│   └── test_dpi.pcap
│
├── src/main/java/com/packetanalyzer/
│   ├── Main.java
│   ├── Packet.java
│   ├── PcapReader.java
│   ├── PacketParser.java
│   ├── SniExtractor.java
│   ├── RuleManager.java
│   ├── ConnectionTracker.java
│   ├── NetworkInterfaceManager.java
│   ├── LivePacketCapture.java
│   ├── LiveCaptureService.java
│   └── PacketAnalyzerGUI.java
│
├── pom.xml
└── README.md
```

## Supported Scope and Limitations

- Offline analysis supports classic Ethernet PCAP files.
- Offline packet parsing supports IPv4, TCP and UDP.
- Live packet capture is implemented using Pcap4J and Npcap.
- TLS SNI and HTTP Host extraction depend on the relevant data being available in an individual packet.
- Modern encrypted ClientHello (ECH), fragmented handshakes and encrypted payloads can prevent hostname extraction.
- IPv6, VLAN-tagged frames, PCAP-NG, IP fragment reassembly and TCP stream reassembly are not implemented in the offline parser.
- Live capture is for monitoring and analysis; it does not block or modify actual network traffic.
- Offline DROP decisions do not affect real network communication.

## Project Objective

The objective of this project is to understand network packet structures, implement packet analysis using Java, explore Deep Packet Inspection concepts, monitor live network traffic, and apply configurable filtering rules to offline packet captures.

## Author

**Abhishek Kumar Bharti**