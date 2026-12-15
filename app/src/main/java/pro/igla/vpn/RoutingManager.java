package pro.igla.vpn;
import org.json.*;
import java.util.List;

/** Applies user routes only to a live tunnel; base candidate remains proxy-only for QA. */
final class RoutingManager {
    private RoutingManager() {}
    private static JSONArray arr(String v) { return new JSONArray().put(v); }
    private static JSONObject xroute(String target) throws JSONException {
        return new JSONObject().put("type","field").put("outboundTag",target);
    }
    private static JSONObject sroute(String target) throws JSONException {
        return new JSONObject().put("action","route").put("outbound",target);
    }
    static String compile(String base,boolean xray,RoutingSettings settings) throws JSONException {
        try{return compile(base,xray,settings,null);}
        catch(java.io.IOException e){throw new IllegalArgumentException(e.getMessage(),e);}
    }
    static String compile(String base,boolean xray,RoutingSettings settings,GeoStore.Snapshot geo) throws JSONException,java.io.IOException {
        if(!settings.supports(xray))throw new IllegalArgumentException("Стратегия DomainStrategy не поддерживается выбранным ядром");
        if(!settings.customRoutes()) return base;
        if(GeoStore.needed(settings)&&geo==null)throw new java.io.IOException("Установите геобазы в настройках маршрутизации");
        JSONObject root=new JSONObject(base);
        JSONArray out=root.getJSONArray("outbounds");
        List<RoutingSettings.Rule> list=settings.effectiveRules();
        if(xray) {
            out.put(new JSONObject().put("protocol","freedom").put("tag","direct"));
            out.put(new JSONObject().put("protocol","blackhole").put("tag","block"));
            root.getJSONArray("inbounds").getJSONObject(0).put("sniffing",new JSONObject()
                .put("enabled",true).put("routeOnly",true).put("destOverride",new JSONArray().put("http").put("tls").put("quic")));
            JSONObject routing=root.optJSONObject("routing");
            if(routing==null) {routing=new JSONObject();root.put("routing",routing);}
            JSONArray rules=new JSONArray();
            JSONArray existing=routing.optJSONArray("rules");
            if(existing!=null) for(int i=0;i<existing.length();i++) rules.put(existing.get(i));
            // Until split DNS is implemented, DNS stays on the proxy path.
            rules.put(xroute("proxy").put("inboundTag",arr("tun")).put("port","53"));
            for(RoutingSettings.Rule r:list) {
                JSONObject item=xroute(r.action.name().toLowerCase(java.util.Locale.ROOT)).put("inboundTag",arr("tun"));
                switch(r.kind) {
                    case DOMAIN: item.put("domain",arr("domain:"+r.value));break;
                    case EXACT: item.put("domain",arr("full:"+r.value));break;
                    case IP: item.put("ip",arr(r.value));break;
                    case PORT: item.put("port",r.value);break;
                    case GEOIP: item.put("ip",arr(geo.reference(r,true)));break;
                    case GEOSITE: item.put("domain",arr(geo.reference(r,true)));break;
                }
                rules.put(item);
            }
            if(settings.domainStrategy==RoutingSettings.DomainStrategy.IP_IF_NON_MATCH){
                if(settings.fallback()!=RoutingSettings.Action.PROXY||!"proxy".equals(out.getJSONObject(0).optString("tag")))
                    throw new IllegalArgumentException("IPIfNonMatch требует первый outbound proxy");
                // No unconditional TUN match: allow native DNS second pass.
            }else rules.put(xroute(settings.fallback().name().toLowerCase(java.util.Locale.ROOT)).put("inboundTag",arr("tun")));
            String strategy=settings.domainStrategy==RoutingSettings.DomainStrategy.IP_IF_NON_MATCH?"IPIfNonMatch":
                settings.domainStrategy==RoutingSettings.DomainStrategy.IP_ON_DEMAND?"IPOnDemand":"AsIs";
            routing.put("domainStrategy",strategy).put("rules",rules);
        } else {
            out.put(new JSONObject().put("type","direct").put("tag","direct"));
            JSONObject route=root.getJSONObject("route");
            JSONArray rules=new JSONArray();
            JSONArray previous=route.optJSONArray("rules");
            java.util.Set<String> seen=new java.util.HashSet<>();
            JSONArray sets=new JSONArray();
            rules.put(new JSONObject().put("inbound","tun").put("action","sniff"));
            if(previous!=null) for(int i=0;i<previous.length();i++) rules.put(previous.get(i));
            rules.put(new JSONObject().put("inbound","tun").put("protocol","dns").put("action","hijack-dns"));
            if(settings.domainStrategy==RoutingSettings.DomainStrategy.SING_RESOLVE)
                rules.put(new JSONObject().put("inbound","tun").put("action","resolve"));
            for(RoutingSettings.Rule r:list) {
                JSONObject item=(r.action==RoutingSettings.Action.BLOCK?new JSONObject().put("action","reject"):
                    sroute(r.action.name().toLowerCase(java.util.Locale.ROOT))).put("inbound","tun");
                switch(r.kind) {
                    case DOMAIN: item.put("domain_suffix",arr(r.value));break;
                    case EXACT: item.put("domain",arr(r.value));break;
                    case IP: item.put("ip_cidr",arr(r.value));break;
                    case PORT: item.put("port",Integer.parseInt(r.value));break;
                    case GEOIP: case GEOSITE:
                        String tag=r.kind.name().toLowerCase(java.util.Locale.ROOT)+"-"+r.value;
                        if(seen.add(tag))sets.put(new JSONObject().put("type","local").put("tag",tag)
                            .put("format",geo.format()).put("path",geo.reference(r,false)));
                        item.put("rule_set",arr(tag));break;
                }
                rules.put(item);
            }
            // Explicit TUN fallback; keep non-TUN diagnostic traffic on proxy.
            rules.put(sroute(settings.fallback().name().toLowerCase(java.util.Locale.ROOT)).put("inbound","tun"));
            route.put("final","proxy").put("rules",rules);
            if(sets.length()>0)route.put("rule_set",sets);
        }
        return root.toString();
    }
}
