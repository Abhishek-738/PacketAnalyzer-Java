package com.packetanalyzer;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;

public final class SniExtractor {
    private SniExtractor(){}
    private static int u(byte[] b,int i){return b[i]&255;}
    private static int u16(byte[] b,int i){return (u(b,i)<<8)|u(b,i+1);}
    private static boolean has(byte[] b,int i,int n){return i>=0&&n>=0&&i+n<=b.length;}
    public static Optional<String> extractSni(byte[] b){
        try {
            if(!has(b,0,9)||u(b,0)!=22)return Optional.empty();int ver=u16(b,1);if(ver<0x0300||ver>0x0304||u(b,5)!=1)return Optional.empty();
            int o=9; o+=2+32;if(!has(b,o,1))return Optional.empty();int sid=u(b,o);o+=1+sid;
            if(!has(b,o,2))return Optional.empty();int cs=u16(b,o);o+=2+cs;if(!has(b,o,1))return Optional.empty();int cm=u(b,o);o+=1+cm;
            if(!has(b,o,2))return Optional.empty();int extLen=u16(b,o);o+=2;int end=Math.min(b.length,o+extLen);
            while(has(b,o,4)&&o+4<=end){int type=u16(b,o),len=u16(b,o+2);o+=4;if(o+len>end)return Optional.empty();
                if(type==0&&len>=5){int nameLen=u16(b,o+3);if(u(b,o+2)==0&&nameLen<=len-5)return Optional.of(new String(b,o+5,nameLen,StandardCharsets.US_ASCII));}
                o+=len;
            }
        }catch(RuntimeException ignored){} return Optional.empty();
    }
    public static Optional<String> extractHttpHost(byte[] b){
        String s=new String(b,StandardCharsets.ISO_8859_1);String upper=s.toUpperCase(Locale.ROOT);
        if(!(upper.startsWith("GET ")||upper.startsWith("POST ")||upper.startsWith("PUT ")||upper.startsWith("HEAD ")||upper.startsWith("DELETE ")||upper.startsWith("PATCH ")||upper.startsWith("OPTIONS ")))return Optional.empty();
        for(String line:s.split("\\r?\\n"))if(line.toLowerCase(Locale.ROOT).startsWith("host:"))return Optional.of(line.substring(5).trim());return Optional.empty();
    }
    public static String classify(String domain,int sport,int dport,int protocol){
        String d=domain.toLowerCase(Locale.ROOT);
        if(d.contains("youtube"))return "YOUTUBE";if(d.contains("facebook")||d.contains("fbcdn"))return "FACEBOOK";if(d.contains("google"))return "GOOGLE";if(d.contains("instagram"))return "INSTAGRAM";if(d.contains("twitter")||d.contains("x.com"))return "TWITTER";if(d.contains("netflix"))return "NETFLIX";if(d.contains("amazon"))return "AMAZON";if(d.contains("microsoft")||d.contains("live.com"))return "MICROSOFT";if(d.contains("apple"))return "APPLE";if(d.contains("whatsapp"))return "WHATSAPP";if(d.contains("telegram"))return "TELEGRAM";if(d.contains("tiktok"))return "TIKTOK";if(d.contains("spotify"))return "SPOTIFY";if(d.contains("zoom"))return "ZOOM";if(d.contains("discord"))return "DISCORD";if(d.contains("github"))return "GITHUB";if(d.contains("cloudflare"))return "CLOUDFLARE";
        if(sport==53||dport==53)return "DNS";if((sport==443||dport==443)&&protocol==17)return "QUIC";if(sport==80||dport==80)return "HTTP";if(sport==443||dport==443)return "HTTPS/TLS";return "UNKNOWN";
    }
}
