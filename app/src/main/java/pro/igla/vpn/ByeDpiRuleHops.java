package pro.igla.vpn;

import android.net.Network;
import java.io.IOException;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/** Service-owned extra SOCKS processes, shared by identical protocol/strategy. */
final class ByeDpiRuleHops {
    static final int LIMIT=4;
    final Map<String,Integer> tcp=new LinkedHashMap<>(), udp=new LinkedHashMap<>();
    private final List<ByeDpiScanner> processes=new CopyOnWriteArrayList<>();
    private final Map<List<String>,Integer> tcpPorts=new HashMap<>(),udpPorts=new HashMap<>();
    private volatile boolean cancelled;
    static String key(RoutingSettings.Rule rule){return RoutingPresetEditor.id(rule)+"\n"+rule.strategy;}
    int size(){return processes.size();}
    void open(TunnelService service,RoutingSettings routing,Network network,boolean allowUdp,BooleanSupplier stopping,Consumer<String> progress)throws Exception{
        for(RoutingSettings.Rule rule:routing.effectiveRules())if(rule.strategy.startsWith("tcp:"))
            add(service,rule,network,false,stopping,progress);
        if(allowUdp)for(RoutingSettings.Rule rule:routing.activeUdpRules())if(rule.strategy.startsWith("udp:"))
            add(service,rule,network,true,stopping,progress);
    }
    private void add(TunnelService service,RoutingSettings.Rule rule,Network network,boolean datagram,BooleanSupplier stopping,Consumer<String> progress)throws Exception{
        if(cancelled||stopping.getAsBoolean()||!network.equals(service.coreUnderlyingNetwork()))throw new IOException("ByeDPI: сеть или правила изменились");
        ByeDpiScanner.Strategy strategy;
        if(datagram){
            int n=Integer.parseInt(rule.strategy.substring(4));
            strategy=new ByeDpiScanner.Strategy("UDP fake "+n,n==0?Collections.emptyList():Arrays.asList("--udp-fake",Integer.toString(n)));
        }else strategy=ByeDpiPresets.resolve(ByeDpiPresets.selected(rule.strategy.substring(4)),
            rule.kind==RoutingSettings.Kind.DOMAIN||rule.kind==RoutingSettings.Kind.EXACT?rule.value:"");
        Map<List<String>,Integer> ports=datagram?udpPorts:tcpPorts;
        Integer port=ports.get(strategy.args);
        if(port==null){
            if(processes.size()>=LIMIT)throw new IOException("ByeDPI: не более "+LIMIT+" дополнительных разных стратегий на сеанс");
            progress.accept((datagram?"UDP":"TCP")+" · "+strategy.name);
            ByeDpiScanner hop=new ByeDpiScanner(service);
            processes.add(hop);
            if(cancelled||stopping.getAsBoolean())throw new IOException("ByeDPI: запуск отменён");
            port=hop.openHop(strategy,network,datagram);
            hop.requireUnderlyingNetwork(network);
            ports.put(strategy.args,port);
        }
        (datagram?udp:tcp).put(key(rule),port);
    }
    void requireNetwork(Network network)throws IOException{
        for(ByeDpiScanner hop:processes)hop.requireUnderlyingNetwork(network);
    }
    void watch(Runnable stopped){for(ByeDpiScanner hop:processes)hop.watchHopExit(stopped);}
    void cancel(){cancelled=true;for(ByeDpiScanner hop:processes)hop.cancel();}
    void close(){cancel();for(ByeDpiScanner hop:processes)hop.closeHop();processes.clear();}
}
