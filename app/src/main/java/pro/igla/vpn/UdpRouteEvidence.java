package pro.igla.vpn;

import java.util.*;

/** STUN evidence for an exact IPv4 address and port, not for the whole domain. */
final class UdpRouteEvidence {
    static final class Row {
        final String target,endpoint;
        boolean direct;
        int fake=-1;
        Row(String target,String endpoint){this.target=target;this.endpoint=endpoint;}
        RoutingSettings.Rule rule(){
            if(endpoint.isEmpty()||(!direct&&fake<0))return null;
            return new RoutingSettings.Rule(direct?RoutingSettings.Action.DIRECT:RoutingSettings.Action.BYEDPI,
                RoutingSettings.Kind.IP_PORT,endpoint,direct?"":"udp:"+fake);
        }
    }
    static List<String> targets(String input){
        Set<String> out=new LinkedHashSet<>();
        for(String line:RoutingSettings.lines(input)){
            String[] pair=line.split(":",-1);
            if(pair.length!=2)throw new IllegalArgumentException("Формат: STUN-сервер:порт");
            String host=pair[0].trim();
            if(host.matches("[0-9.]+"))host=RoutingSettings.normalize(RoutingSettings.Kind.IP_PORT,host+":"+pair[1]).split(":")[0];
            else host=RoutingSettings.normalize(RoutingSettings.Kind.EXACT,host);
            String port=RoutingSettings.normalize(RoutingSettings.Kind.PORT,pair[1]);
            if(port.equals("53"))throw new IllegalArgumentException("DNS проверяется отдельно");
            out.add(host+":"+port);
        }
        if(out.isEmpty()||out.size()>4)throw new IllegalArgumentException("Введите от 1 до 4 STUN-серверов");
        return new ArrayList<>(out);
    }
    static String report(List<Row> rows){
        StringBuilder result=new StringBuilder("STUN · только IPv4:порт · VPN/TUN не проверен\n");
        for(Row row:rows)result.append(row.target).append(" · ").append(row.endpoint.isEmpty()?"IPv4 не найден":row.endpoint)
            .append(" · ").append(row.direct?"Direct":row.fake>=0?"ByeDPI · "+ByeDpiUdpStrategy.label(row.fake):"Не подтверждено").append('\n');
        return result.toString();
    }
    static List<RoutingSettings.Rule> additions(RoutingSettings old,List<Row> rows){
        Set<String> ids=new HashSet<>(),strategies=new HashSet<>();
        for(RoutingSettings.Rule r:old.effectiveRules())if(!r.strategy.isEmpty())strategies.add(CountryRouteEvidence.key(r));
        for(RoutingSettings.Rule r:old.udpRules){ids.add(RoutingPresetEditor.id(r));if(!r.strategy.isEmpty())strategies.add(CountryRouteEvidence.key(r));}
        List<RoutingSettings.Rule> added=new ArrayList<>();
        for(Row row:rows){
            RoutingSettings.Rule r=row.rule();
            if(r==null||ids.contains(RoutingPresetEditor.id(r)))continue;
            if(!r.strategy.isEmpty()){
                String key=CountryRouteEvidence.key(r);
                if(!strategies.contains(key)&&strategies.size()>=ByeDpiRuleHops.LIMIT)continue;
                strategies.add(key);
            }
            ids.add(RoutingPresetEditor.id(r));added.add(r);
        }
        return added;
    }
    private UdpRouteEvidence(){}
}
