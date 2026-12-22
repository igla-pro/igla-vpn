package pro.igla.vpn;

import android.content.SharedPreferences;
import java.util.*;
import org.json.*;

/** HTTPS-only observation, tied to one country list, ordinary network and scan. */
final class CountryRouteEvidence {
    static final class Row {
        final String host; boolean direct,vpn; String strategy=""; long ms=Long.MAX_VALUE;
        Row(String host){this.host=RoutingSettings.normalize(RoutingSettings.Kind.EXACT,host);}
        RoutingSettings.Action action(){return direct?RoutingSettings.Action.DIRECT:!strategy.isEmpty()?RoutingSettings.Action.BYEDPI:vpn?RoutingSettings.Action.PROXY:null;}
        void hit(String key,long delay){if(delay>=0&&delay<ms){strategy=key;ms=delay;}}
    }
    private static final String KEY="country_route_evidence_v1";
    static void clear(SharedPreferences p){p.edit().remove(KEY).apply();}
    static void save(SharedPreferences p,String country,String network,Collection<Row> rows)throws JSONException{
        JSONArray items=new JSONArray();
        for(Row row:rows)items.put(new JSONObject().put("host",row.host).put("direct",row.direct).put("vpn",row.vpn).put("strategy",row.strategy));
        p.edit().putString(KEY,new JSONObject().put("country",country).put("network",network)
            .put("time",System.currentTimeMillis()).put("rows",items).toString()).apply();
    }
    static List<Row> read(SharedPreferences p,String country,String network){
        List<Row> out=new ArrayList<>();
        try{
            JSONObject root=new JSONObject(p.getString(KEY,"{}"));
            long age=System.currentTimeMillis()-root.getLong("time");
            if(network.isEmpty()||!country.equals(root.getString("country"))||!network.equals(root.getString("network"))||age<0||age>24*60*60*1000L)return out;
            JSONArray items=root.getJSONArray("rows");
            if(items.length()>CountryByeDpi.MAX_CONTROL)return out;
            for(int i=0;i<items.length();i++){JSONObject j=items.getJSONObject(i);Row row=new Row(j.getString("host"));row.direct=j.getBoolean("direct");row.vpn=j.getBoolean("vpn");row.strategy=j.getString("strategy");
                if(!row.strategy.isEmpty())new RoutingSettings.Rule(RoutingSettings.Action.BYEDPI,RoutingSettings.Kind.EXACT,row.host,"tcp:"+row.strategy);
                out.add(row);}
        }catch(Exception invalid){out.clear();}
        return out;
    }
    static String report(List<Row> rows){
        StringBuilder out=new StringBuilder("HTTPS · только проверенные точные имена; UDP не проверялся\n");
        for(Row row:rows)out.append(row.host).append(" · ").append(row.direct?"Direct":!row.strategy.isEmpty()?"ByeDPI · "+ByeDpiPresets.title(row.strategy):row.vpn?"VPN · прокси":"Не подтверждено").append('\n');
        return out.toString();
    }
    static List<RoutingSettings.Rule> propose(RoutingSettings old,List<Row> observations){
        List<RoutingSettings.Rule> rules=RoutingPresetEditor.entries(old);
        Set<String> ids=new HashSet<>(),strategies=new HashSet<>();
        for(RoutingSettings.Rule r:rules){ids.add(RoutingPresetEditor.id(r));if(!r.strategy.isEmpty())strategies.add(key(r));}
        for(RoutingSettings.Rule r:old.udpRules)if(!r.strategy.isEmpty())strategies.add(key(r));
        for(Row row:observations){
            RoutingSettings.Action action=row.action();if(action==null)continue;
            RoutingSettings.Rule rule=new RoutingSettings.Rule(action,RoutingSettings.Kind.EXACT,row.host,
                action==RoutingSettings.Action.BYEDPI?"tcp:"+row.strategy:"");
            // Preserve any manual exact rule and do not exceed the per-session process bound.
            if(ids.contains(RoutingPresetEditor.id(rule)))continue;
            if(!rule.strategy.isEmpty()&&!strategies.contains(key(rule))&&strategies.size()>=ByeDpiRuleHops.LIMIT)continue;
            if(!rule.strategy.isEmpty())strategies.add(key(rule));
            ids.add(RoutingPresetEditor.id(rule));rules.add(rule);
        }
        return rules;
    }
    private static String key(RoutingSettings.Rule rule){
        if(rule.strategy.startsWith("udp:"))return rule.strategy;
        ByeDpiScanner.Strategy resolved=ByeDpiPresets.resolve(ByeDpiPresets.selected(rule.strategy.substring(4)),
            rule.kind==RoutingSettings.Kind.DOMAIN||rule.kind==RoutingSettings.Kind.EXACT?rule.value:"");
        return "tcp:"+resolved.args.toString();
    }
}
