package com.packetanalyzer;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.Map;

/** Tracks bidirectional network flows using the standard five-tuple. */
public class ConnectionTracker {
    public record FlowKey(String src,String dst,int srcPort,int dstPort,int protocol) {
        FlowKey reverse(){return new FlowKey(dst,src,dstPort,srcPort,protocol);}
    }
    public static class Flow {public final long firstSeen=System.currentTimeMillis();public volatile long lastSeen=firstSeen;public final LongAdder packets=new LongAdder(),bytes=new LongAdder();public volatile String application="UNKNOWN",domain="";public volatile boolean blocked;}
    private final ConcurrentHashMap<FlowKey,Flow> flows=new ConcurrentHashMap<>();
    public Flow update(Packet p){FlowKey k=new FlowKey(p.sourceIp,p.destinationIp,p.sourcePort,p.destinationPort,p.protocol);Flow f=flows.get(k);if(f==null)f=flows.get(k.reverse());if(f==null)f=flows.computeIfAbsent(k,x->new Flow());f.lastSeen=System.currentTimeMillis();f.packets.increment();f.bytes.add(p.data.length);return f;}
    public Map<FlowKey,Flow> getFlows(){return Map.copyOf(flows);} public int size(){return flows.size();}
}
