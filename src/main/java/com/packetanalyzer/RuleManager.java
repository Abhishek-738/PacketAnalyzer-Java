package com.packetanalyzer;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Locale;

/** Thread-safe IP, port, application and domain blocking rules. */
public class RuleManager {
    private final Set<String> ips=ConcurrentHashMap.newKeySet(), domains=ConcurrentHashMap.newKeySet(), apps=ConcurrentHashMap.newKeySet();
    private final Set<Integer> ports=ConcurrentHashMap.newKeySet();
    public void blockIp(String ip){ips.add(ip.trim());} public void unblockIp(String ip){ips.remove(ip.trim());}
    public void blockPort(int port){if(port<0||port>65535)throw new IllegalArgumentException("Port must be 0-65535");ports.add(port);} public void unblockPort(int p){ports.remove(p);}
    public void blockDomain(String d){domains.add(d.toLowerCase(Locale.ROOT));} public void unblockDomain(String d){domains.remove(d.toLowerCase(Locale.ROOT));}
    public void blockApp(String a){apps.add(a.toUpperCase(Locale.ROOT));} public void unblockApp(String a){apps.remove(a.toUpperCase(Locale.ROOT));}
    private boolean domainBlocked(String domain){String d=domain.toLowerCase(Locale.ROOT);for(String rule:domains){if(rule.equals(d))return true;if(rule.startsWith("*.")&&(d.equals(rule.substring(2))||d.endsWith(rule.substring(1))))return true;}return false;}
    public String reason(Packet p,String app,String domain){
        if(ips.contains(p.sourceIp))return "source IP "+p.sourceIp;
        if(ports.contains(p.sourcePort))return "source port "+p.sourcePort;if(ports.contains(p.destinationPort))return "destination port "+p.destinationPort;
        if(apps.contains(app.toUpperCase(Locale.ROOT)))return "application "+app;
        if(!domain.isBlank()&&domainBlocked(domain))return "domain "+domain;return null;
    }
}
