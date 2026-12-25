package com.packetanalyzer;

import java.util.Arrays;

public class Packet {
    public long timestampSeconds, timestampMicros;
    public byte[] data;
    public String sourceMac="", destinationMac="", sourceIp="", destinationIp="";
    public int etherType, ipVersion, protocol, ttl, sourcePort, destinationPort;
    public long sequenceNumber, acknowledgementNumber;
    public int tcpFlags;
    public int payloadOffset, payloadLength;
    public boolean hasIp, hasTcp, hasUdp;
    public byte[] payload() { return Arrays.copyOfRange(data, payloadOffset, payloadOffset + payloadLength); }
    public String protocolName() { return switch(protocol) { case 1 -> "ICMP"; case 6 -> "TCP"; case 17 -> "UDP"; default -> "Unknown("+protocol+")"; }; }
    public String tcpFlagsText() {
        StringBuilder s=new StringBuilder(); int[] masks={2,16,1,4,8,32}; String[] names={"SYN","ACK","FIN","RST","PSH","URG"};
        for(int i=0;i<masks.length;i++) if((tcpFlags&masks[i])!=0){if(s.length()>0)s.append(' ');s.append(names[i]);}
        return s.length()==0?"none":s.toString();
    }
}
