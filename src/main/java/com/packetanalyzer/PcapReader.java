package com.packetanalyzer;

import java.io.*;
import java.nio.*;
import java.nio.file.*;

/** Reader for classic PCAP files (microsecond and nanosecond variants). */
public class PcapReader implements AutoCloseable {
    private final DataInputStream in;
    private final ByteOrder order;
    private final boolean nano;
    public final int versionMajor, versionMinor, snapLength, linkType;

    public PcapReader(String filename) throws IOException {
        in=new DataInputStream(new BufferedInputStream(Files.newInputStream(Path.of(filename))));
        byte[] h=in.readNBytes(24); if(h.length!=24) throw new IOException("Invalid PCAP global header");
        int magic=(h[0]&255)|((h[1]&255)<<8)|((h[2]&255)<<16)|((h[3]&255)<<24);
        if(magic==0xa1b2c3d4){order=ByteOrder.LITTLE_ENDIAN;nano=false;}
        else if(magic==0xd4c3b2a1){order=ByteOrder.BIG_ENDIAN;nano=false;}
        else if(magic==0xa1b23c4d){order=ByteOrder.LITTLE_ENDIAN;nano=true;}
        else if(magic==0x4d3cb2a1){order=ByteOrder.BIG_ENDIAN;nano=true;}
        else throw new IOException("Unsupported/invalid PCAP magic number");
        ByteBuffer b=ByteBuffer.wrap(h).order(order); versionMajor=Short.toUnsignedInt(b.getShort(4)); versionMinor=Short.toUnsignedInt(b.getShort(6));
        snapLength=b.getInt(16); linkType=b.getInt(20);
        if(linkType!=1) throw new IOException("Only Ethernet PCAP files are supported (link type="+linkType+")");
    }
    public Packet next() throws IOException {
        byte[] h=in.readNBytes(16); if(h.length==0)return null; if(h.length!=16)throw new EOFException("Truncated packet header");
        ByteBuffer b=ByteBuffer.wrap(h).order(order); long sec=Integer.toUnsignedLong(b.getInt()), frac=Integer.toUnsignedLong(b.getInt());
        long incl=Integer.toUnsignedLong(b.getInt()); b.getInt();
        if(incl>65535 || incl>snapLength) throw new IOException("Invalid packet length: "+incl);
        byte[] bytes=in.readNBytes((int)incl); if(bytes.length!=incl)throw new EOFException("Truncated packet data");
        Packet p=new Packet();p.timestampSeconds=sec;p.timestampMicros=nano?frac/1000:frac;p.data=bytes;return p;
    }
    public void close() throws IOException {in.close();}
}
