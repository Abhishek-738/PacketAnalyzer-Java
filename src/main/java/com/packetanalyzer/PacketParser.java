package com.packetanalyzer;

public final class PacketParser {
    private PacketParser(){}
    private static int u(byte b){return b&255;}
    private static int u16(byte[] d,int o){return (u(d[o])<<8)|u(d[o+1]);}
    private static long u32(byte[] d,int o){return ((long)u(d[o])<<24)|((long)u(d[o+1])<<16)|((long)u(d[o+2])<<8)|u(d[o+3]);}
    private static String mac(byte[] d,int o){return String.format("%02x:%02x:%02x:%02x:%02x:%02x",u(d[o]),u(d[o+1]),u(d[o+2]),u(d[o+3]),u(d[o+4]),u(d[o+5]));}
    private static String ip(byte[] d,int o){return u(d[o])+"."+u(d[o+1])+"."+u(d[o+2])+"."+u(d[o+3]);}
    public static boolean parse(Packet p){
        byte[] d=p.data; int n=d.length; if(n<14)return false;
        p.destinationMac=mac(d,0);p.sourceMac=mac(d,6);p.etherType=u16(d,12);int off=14;
        if(p.etherType==0x0800){
            if(n<off+20)return false;int vihl=u(d[off]);p.ipVersion=vihl>>>4;if(p.ipVersion!=4)return false;
            int ihl=(vihl&15)*4;if(ihl<20||n<off+ihl)return false;
            p.ttl=u(d[off+8]);p.protocol=u(d[off+9]);p.sourceIp=ip(d,off+12);p.destinationIp=ip(d,off+16);p.hasIp=true;off+=ihl;
            if(p.protocol==6){if(n<off+20)return false;p.sourcePort=u16(d,off);p.destinationPort=u16(d,off+2);p.sequenceNumber=u32(d,off+4);p.acknowledgementNumber=u32(d,off+8);int th=(u(d[off+12])>>>4)*4;p.tcpFlags=u(d[off+13]);if(th<20||n<off+th)return false;p.hasTcp=true;off+=th;}
            else if(p.protocol==17){if(n<off+8)return false;p.sourcePort=u16(d,off);p.destinationPort=u16(d,off+2);p.hasUdp=true;off+=8;}
        }
        p.payloadOffset=off;p.payloadLength=Math.max(0,n-off);return true;
    }
}
