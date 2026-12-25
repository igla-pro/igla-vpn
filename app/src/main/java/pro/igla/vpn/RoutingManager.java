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
        return compile(base,xray,settings,geo,0,null);
    }
    private static String target(RoutingSettings.Action action,int byePort,boolean vpnAvailable){
        if(action==RoutingSettings.Action.PROXY&&!vpnAvailable)return "block";
        return action==RoutingSettings.Action.BYEDPI?(byePort>0?"byedpi":"block"):action.name().toLowerCase(java.util.Locale.ROOT);
    }
    private static String ruleTarget(RoutingSettings.Rule r,int port,boolean vpnAvailable,boolean udp,ByeDpiRuleHops hops){
        if(r.action!=RoutingSettings.Action.BYEDPI)return target(r.action,port,vpnAvailable);
        if(r.strategy.startsWith(udp?"udp:":"tcp:")){
            Integer override=hops==null?null:(udp?hops.udp:hops.tcp).get(ByeDpiRuleHops.key(r));
            return override==null?"block":ruleTag(udp,override);
        }
        return port==0?"block":udp?"byedpi-udp":"byedpi";
    }
    private static String ruleTag(boolean udp,int port){return "byedpi-rule-"+(udp?"udp-":"tcp-")+port;}
    private static void appendRuleHops(JSONArray out,boolean xray,ByeDpiRuleHops hops)throws JSONException{
        if(hops==null)return;
        for(boolean udp:new boolean[]{false,true})for(int port:new java.util.LinkedHashSet<Integer>((udp?hops.udp:hops.tcp).values())){
            JSONObject local=new JSONObject().put("tag",ruleTag(udp,port)).put(xray?"protocol":"type","socks");
            if(xray)local.put("settings",new JSONObject().put("address","127.0.0.1").put("port",port));
            else local.put("server","127.0.0.1").put("server_port",port).put("network",udp?"udp":"tcp");
            out.put(local);
        }
    }
    private static JSONObject singRule(String target)throws JSONException{
        return "block".equals(target)?new JSONObject().put("action","reject"):sroute(target);
    }
    private static JSONObject udpRule(ByeDpiUdpPolicy policy,boolean xray)throws JSONException{
        JSONObject rule=policy.rule(xray,"proxy");
        if(policy==ByeDpiUdpPolicy.BYEDPI)rule.put(xray?"outboundTag":"outbound","byedpi-udp");
        return rule;
    }
    private static void xmatch(JSONObject item,RoutingSettings.Rule r,GeoStore.Snapshot geo)throws JSONException,java.io.IOException{
        switch(r.kind){
            case DOMAIN: item.put("domain",arr(RoutingSettings.xDomain(r)));break;
            case EXACT: item.put("domain",arr("full:"+r.value));break;
            case IP: item.put("ip",arr(r.value));break;
            case IP_PORT: {String[] pair=r.value.split(":");item.put("ip",arr(pair[0]+"/32")).put("port",pair[1]);break;}
            case PORT: item.put("port",r.value);break;
            case APP: item.put("user",arr(XrayAppRouting.PREFIX+r.value));break;
            case GEOIP: item.put("ip",arr(geo.reference(r,true)));break;
            case GEOSITE: item.put("domain",arr(geo.reference(r,true)));break;
        }
    }
    private static void smatch(JSONObject item,RoutingSettings.Rule r,GeoStore.Snapshot geo,java.util.Set<String> seen,JSONArray sets)throws JSONException,java.io.IOException{
        switch(r.kind){
            case DOMAIN: item.put(RoutingSettings.singDomainKey(r),arr(RoutingSettings.singDomainValue(r)));break;
            case EXACT: item.put("domain",arr(r.value));break;
            case IP: item.put("ip_cidr",arr(r.value));break;
            case IP_PORT: {String[] pair=r.value.split(":");item.put("ip_cidr",arr(pair[0]+"/32")).put("port",Integer.parseInt(pair[1]));break;}
            case PORT: item.put("port",Integer.parseInt(r.value));break;
            case APP: item.put("package_name",arr(r.value));break;
            case GEOIP: case GEOSITE:
                String tag=r.kind.name().toLowerCase(java.util.Locale.ROOT)+"-"+r.value;
                if(seen.add(tag))sets.put(new JSONObject().put("type","local").put("tag",tag)
                    .put("format",geo.format()).put("path",geo.reference(r,false)));
                item.put("rule_set",arr(tag));break;
        }
    }
    /** DNS and explicit blocking rules precede UDP exceptions, then the UDP default. */
    private static void appendUdp(JSONArray rules,boolean xray,List<RoutingSettings.Rule> exceptions,ByeDpiUdpPolicy policy,
                                  int byePort,boolean vpnAvailable,GeoStore.Snapshot geo,java.util.Set<String> seen,JSONArray sets,ByeDpiRuleHops hops)
            throws JSONException,java.io.IOException{
        if(policy==null)return;
        for(RoutingSettings.Rule r:exceptions){
            String target=ruleTarget(r,byePort,vpnAvailable,true,hops);
            if(xray){
                JSONObject item=xroute(target).put("inboundTag",arr("tun")).put("network","udp").put("port","1-52,54-65535");
                xmatch(item,r,geo);rules.put(item);
            }else{
                JSONObject item=singRule(target).put("inbound","tun").put("network","udp");
                if(r.kind!=RoutingSettings.Kind.PORT&&r.kind!=RoutingSettings.Kind.IP_PORT)item.put("port_range",new JSONArray().put("1:52").put("54:65535"));
                smatch(item,r,geo,seen,sets);rules.put(item);
            }
        }
        rules.put(udpRule(policy,xray));
    }
    static String compile(String base,boolean xray,RoutingSettings settings,GeoStore.Snapshot geo,int byePort,ByeDpiUdpPolicy hybridUdp) throws JSONException,java.io.IOException {
        return compile(base,xray,settings,geo,byePort,hybridUdp,true);
    }
    static String compile(String base,boolean xray,RoutingSettings settings,GeoStore.Snapshot geo,int byePort,ByeDpiUdpPolicy hybridUdp,boolean vpnAvailable) throws JSONException,java.io.IOException {
        return compile(base,xray,settings,geo,byePort,hybridUdp,vpnAvailable,byePort);
    }
    static String compile(String base,boolean xray,RoutingSettings settings,GeoStore.Snapshot geo,int byePort,ByeDpiUdpPolicy hybridUdp,boolean vpnAvailable,int udpPort) throws JSONException,java.io.IOException {
        return compile(base,xray,settings,geo,byePort,hybridUdp,vpnAvailable,udpPort,null);
    }
    static String compile(String base,boolean xray,RoutingSettings settings,GeoStore.Snapshot geo,int byePort,ByeDpiUdpPolicy hybridUdp,boolean vpnAvailable,int udpPort,ByeDpiRuleHops hops) throws JSONException,java.io.IOException {
        return compile(base,xray,settings,geo,byePort,hybridUdp,vpnAvailable,udpPort,hops,false);
    }
    static String compile(String base,boolean xray,RoutingSettings settings,GeoStore.Snapshot geo,int byePort,ByeDpiUdpPolicy hybridUdp,boolean vpnAvailable,int udpPort,ByeDpiRuleHops hops,boolean relayTcpOnly) throws JSONException,java.io.IOException {
        if((!vpnAvailable||relayTcpOnly)&&settings.domainStrategy==RoutingSettings.DomainStrategy.IP_IF_NON_MATCH)
            throw new IllegalArgumentException("IPIfNonMatch недоступен при отключённом VPN");
        if((!vpnAvailable||relayTcpOnly)&&hybridUdp==ByeDpiUdpPolicy.VPN)hybridUdp=ByeDpiUdpPolicy.BLOCK;
        if(!settings.supports(xray))throw new IllegalArgumentException(settings.hasAppRules()&&xray?XrayAppRouting.UNSUPPORTED:"Стратегия DomainStrategy не поддерживается выбранным ядром");
        if(!settings.customRoutes()) return base;
        if(GeoStore.needed(settings)&&geo==null)throw new java.io.IOException("Установите геобазы в настройках маршрутизации");
        JSONObject root=new JSONObject(base);
        JSONArray out=root.getJSONArray("outbounds");
        List<RoutingSettings.Rule> list=settings.effectiveRules();
        List<RoutingSettings.Rule> udpExceptions=hybridUdp==null?java.util.Collections.emptyList():settings.activeUdpRules();
        if(settings.hasAppRules()){
            if(hybridUdp==null)throw new IllegalArgumentException("Правила приложений требуют новой маршрутизации UDP");
            // Explicit UDP exceptions precede the general application route.
            udpExceptions.addAll(settings.appRules());
            list.sort(java.util.Comparator.comparingInt(r->r.action==RoutingSettings.Action.BLOCK?0:r.kind==RoutingSettings.Kind.APP?1:2));
        }
        if(byePort<0||byePort>65535||udpPort<0||udpPort>65535)throw new IllegalArgumentException("Некорректный порт ByeDPI");
        if(hybridUdp==ByeDpiUdpPolicy.BYEDPI&&udpPort==0)hybridUdp=ByeDpiUdpPolicy.BLOCK;
        if(byePort>0){
            JSONObject local=new JSONObject().put("tag","byedpi").put(xray?"protocol":"type","socks");
            if(xray)local.put("settings",new JSONObject().put("address","127.0.0.1").put("port",byePort));
            else {
                local.put("server","127.0.0.1").put("server_port",byePort);
                local.put("network","tcp");
            }
            out.put(local);
        }
        if(hybridUdp!=null&&udpPort>0&&(hybridUdp==ByeDpiUdpPolicy.BYEDPI||settings.usesByeDpiUdp())){
            JSONObject local=new JSONObject().put("tag","byedpi-udp").put(xray?"protocol":"type","socks");
            if(xray)local.put("settings",new JSONObject().put("address","127.0.0.1").put("port",udpPort));
            else local.put("server","127.0.0.1").put("server_port",udpPort).put("network","udp");
            out.put(local);
        }
        appendRuleHops(out,xray,hops);
        if(hybridUdp!=null)hybridUdp.appendOutbounds(out,xray);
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
            if(settings.hasAppRules()){
                // The patched TUN assigns this identity even when lookup fails.
                // Never allow a missing/ambiguous owner to reach direct, VPN or DPI rules.
                rules.put(xroute("block").put("inboundTag",arr("tun")).put("user",arr(XrayAppRouting.UNKNOWN)));
            }
            boolean udpAdded=false;
            for(RoutingSettings.Rule r:list) {
                if(!udpAdded&&hybridUdp!=null&&r.action!=RoutingSettings.Action.BLOCK){
                    appendUdp(rules,true,udpExceptions,hybridUdp,udpPort,vpnAvailable&&!relayTcpOnly,geo,null,null,hops);udpAdded=true;
                }
                JSONObject item=xroute(ruleTarget(r,byePort,vpnAvailable,false,hops)).put("inboundTag",arr("tun"));
                xmatch(item,r,geo);
                rules.put(item);
            }
            if(!udpAdded&&hybridUdp!=null)appendUdp(rules,true,udpExceptions,hybridUdp,udpPort,vpnAvailable&&!relayTcpOnly,geo,null,null,hops);
            if(settings.domainStrategy==RoutingSettings.DomainStrategy.IP_IF_NON_MATCH){
                if(settings.fallback()!=RoutingSettings.Action.PROXY||!"proxy".equals(out.getJSONObject(0).optString("tag")))
                    throw new IllegalArgumentException("IPIfNonMatch требует первый outbound proxy");
                // No unconditional TUN match: allow native DNS second pass.
            }else rules.put(xroute(target(settings.fallback(),byePort,vpnAvailable)).put("inboundTag",arr("tun")));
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
            if(settings.hasAppRules()){
                // A failed/ambiguous UID lookup must never silently select Direct.
                rules.put(new JSONObject().put("type","logical").put("mode","and").put("action","reject")
                    .put("rules",new JSONArray().put(new JSONObject().put("inbound","tun"))
                        .put(new JSONObject().put("package_name_regex",arr(".+")).put("invert",true))));
            }
            if(settings.domainStrategy==RoutingSettings.DomainStrategy.SING_RESOLVE)
                rules.put(new JSONObject().put("inbound","tun").put("action","resolve"));
            boolean udpAdded=false;
            for(RoutingSettings.Rule r:list) {
                if(!udpAdded&&hybridUdp!=null&&r.action!=RoutingSettings.Action.BLOCK){
                    appendUdp(rules,false,udpExceptions,hybridUdp,udpPort,vpnAvailable&&!relayTcpOnly,geo,seen,sets,hops);udpAdded=true;
                }
                JSONObject item=singRule(ruleTarget(r,byePort,vpnAvailable,false,hops)).put("inbound","tun");
                smatch(item,r,geo,seen,sets);
                rules.put(item);
            }
            // Explicit TUN fallback; keep non-TUN diagnostic traffic on proxy.
            if(!udpAdded&&hybridUdp!=null)appendUdp(rules,false,udpExceptions,hybridUdp,udpPort,vpnAvailable&&!relayTcpOnly,geo,seen,sets,hops);
            rules.put(singRule(target(settings.fallback(),byePort,vpnAvailable)).put("inbound","tun"));
            route.put("final","proxy").put("rules",rules);
            if(sets.length()>0)route.put("rule_set",sets);
        }
        return root.toString();
    }
}
