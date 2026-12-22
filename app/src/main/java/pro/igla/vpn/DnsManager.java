package pro.igla.vpn;
import org.json.*;
import java.util.*;

/** DNS for live TUN and combined TUN scans; proxy preflight remains unchanged. */
final class DnsManager {
    static final String XRAY_TUN_DNS="192.0.2.53"; // synthetic address, never a real resolver
    private DnsManager() {}
    static List<java.net.InetAddress> ordinaryDns(android.content.Context context,android.net.Network network){
        android.net.ConnectivityManager cm=context.getSystemService(android.net.ConnectivityManager.class);
        android.net.LinkProperties links=cm==null||network==null?null:cm.getLinkProperties(network);
        List<java.net.InetAddress> result=new ArrayList<>();
        if(links!=null)for(java.net.InetAddress address:links.getDnsServers())
            if(address!=null&&!address.isAnyLocalAddress()&&!address.isLoopbackAddress()&&
                !address.isMulticastAddress()&&!address.isLinkLocalAddress()&&!result.contains(address))result.add(address);
        return result;
    }
    static DnsSettings.Endpoint ordinaryEndpoint(android.content.Context context,android.net.Network network){
        List<java.net.InetAddress> servers=ordinaryDns(context,network);
        if(servers.isEmpty())return null;
        String address=servers.get(0).getHostAddress().split("%",2)[0];
        return new DnsSettings.Endpoint("udp://"+(address.contains(":")?"["+address+"]":address)+":53");
    }
    private static JSONArray arr(String value) {return new JSONArray().put(value);}
    private static JSONObject xroute(String inbound,String target) throws JSONException {
        return new JSONObject().put("type","field").put("inboundTag",arr(inbound)).put("outboundTag",target);
    }
    private static JSONObject sserver(DnsSettings.Endpoint e,String tag,String detour) throws JSONException {
        JSONObject j=new JSONObject().put("type",e.type).put("tag",tag).put("server",e.host).put("server_port",e.port);
        if(detour!=null)j.put("detour",detour);
        if(e.type.equals("https"))j.put("path",e.path);
        return j;
    }
    private static JSONObject xserver(DnsSettings.Endpoint e,String tag) throws JSONException {
        String address=e.type.equals("udp")?e.host:e.address();
        JSONObject j=new JSONObject().put("address",address).put("tag",tag).put("finalQuery",true);
        if(e.type.equals("udp"))j.put("port",e.port);
        return j;
    }
    /** The chained TCP carrier must not depend on remote UDP DNS. Use the
     * existing tunnel-routed DoH adapter only when no custom DNS was selected. */
    static boolean combinedDefaultDoh(boolean combined,boolean xray,DnsSettings settings) {
        return combined&&xray&&!settings.enabled;
    }
    static String compileLive(String base,boolean xray,RoutingSettings routing,DnsSettings settings,
                              GeoStore.Snapshot geo,boolean combined) throws JSONException,java.io.IOException {
        return compileLive(base,xray,routing,settings,geo,combined,true,null,false);
    }
    static String compileLive(String base,boolean xray,RoutingSettings routing,DnsSettings settings,
                              GeoStore.Snapshot geo,boolean combined,boolean automaticSplitAllowed,
                              DnsSettings.Endpoint operatorDns,boolean byeDpiAvailable) throws JSONException,java.io.IOException {
        // Default sing-box DNS follows unambiguous domain routing. A disabled
        // custom DNS switch must not keep all direct traffic on VPN DNS.
        // Do not alter full VPN, preflight, or explicitly configured DNS.
        if(automaticSplitAllowed&&!xray&&!settings.enabled&&routing.mode!=RoutingSettings.Mode.GLOBAL){
            settings.validate(routing);
            return compileSing(base,routing,DnsSettings.defaults(),true,operatorDns,byeDpiAvailable,true);
        }
        boolean defaultDoh=combinedDefaultDoh(combined,xray,settings);
        if(defaultDoh)
            settings=new DnsSettings(true,false,false,"https://1.1.1.1/dns-query","https://1.0.0.1/dns-query",
                DnsSettings.Strategy.AUTO,"");
        String compiled=compile(base,xray,routing,settings,geo);
        if(!defaultDoh)return compiled;
        // Both resolvers must travel through the authenticated VPN outbound.
        // Never use an ordinary-network fallback for user DNS.
        JSONObject root=new JSONObject(compiled);
        JSONArray servers=root.getJSONObject("dns").getJSONArray("servers");
        servers.getJSONObject(0).put("finalQuery",false);
        servers.put(xserver(settings.domestic,"dns-remote-backup").put("finalQuery",false));
        JSONArray previous=root.getJSONObject("routing").getJSONArray("rules");
        JSONArray rules=new JSONArray();
        for(int i=0;i<previous.length();i++){
            rules.put(previous.get(i));
            if(i==1)rules.put(xroute("dns-remote-backup","proxy"));
        }
        root.getJSONObject("routing").put("rules",rules);
        return root.toString();
    }
    static String compile(String base,boolean xray,RoutingSettings routing,DnsSettings settings) throws JSONException {
        try{return compile(base,xray,routing,settings,null);}
        catch(java.io.IOException e){throw new IllegalArgumentException(e.getMessage(),e);}
    }
    private static boolean domainRule(RoutingSettings.Rule r){
        return r.kind==RoutingSettings.Kind.DOMAIN||r.kind==RoutingSettings.Kind.EXACT||r.kind==RoutingSettings.Kind.GEOSITE;
    }
    private static String xdomain(RoutingSettings.Rule r,GeoStore.Snapshot geo)throws java.io.IOException{
        if(r.kind==RoutingSettings.Kind.GEOSITE){
            if(geo==null)throw new java.io.IOException("Установите геобазы для DNS");
            return geo.reference(r,true);
        }
        return (r.kind==RoutingSettings.Kind.EXACT?"full:":"domain:")+r.value;
    }
    private static JSONObject sdomain(RoutingSettings.Rule r)throws JSONException{
        return new JSONObject().put(r.kind==RoutingSettings.Kind.GEOSITE?"rule_set":r.kind==RoutingSettings.Kind.EXACT?"domain":"domain_suffix",
            arr(r.kind==RoutingSettings.Kind.GEOSITE?"geosite-"+r.value:r.value));
    }
    static String compile(String base,boolean xray,RoutingSettings routing,DnsSettings settings,GeoStore.Snapshot geo) throws JSONException,java.io.IOException {
        settings.validate(routing);
        if(!settings.enabled)return base;
        if(!settings.supports(xray)) throw new IllegalArgumentException("DNS: выбранное ядро не поддерживает DoT или FakeDNS");
        JSONObject root=new JSONObject(base);
        String fallback=settings.split&&routing.mode==RoutingSettings.Mode.SELECTED?"domestic":"remote";
        List<RoutingSettings.Rule> domainRules=new ArrayList<>();
        for(RoutingSettings.Rule r:routing.effectiveRules())if(domainRule(r))domainRules.add(r);
        // Block and proxy categories precede direct categories. Unmatched
        // custom domains always use remote DNS, not a local fallback.
        JSONArray remoteDomains=new JSONArray(),domesticDomains=new JSONArray();
        if(xray&&settings.split)for(RoutingSettings.Rule r:domainRules)
            (r.action==RoutingSettings.Action.DIRECT?domesticDomains:remoteDomains).put(xdomain(r,geo));
        JSONArray servers=new JSONArray();
        JSONObject hosts=new JSONObject();
        for(Map.Entry<String,List<String>> e:settings.hosts.entrySet())hosts.put(e.getKey(),new JSONArray(e.getValue()));
        if(xray) {
            JSONObject remote=xserver(settings.remote,"dns-remote");
            JSONObject domestic=xserver(settings.domestic,"dns-domestic");
            if(settings.split) {
                if(remoteDomains.length()>0)servers.put(new JSONObject(remote.toString()).put("domains",remoteDomains).put("skipFallback",true));
                if(domesticDomains.length()>0)servers.put(new JSONObject(domestic.toString()).put("domains",domesticDomains).put("skipFallback",true));
            }
            servers.put(fallback.equals("remote")?remote:domestic);
            String strategy=settings.strategy==DnsSettings.Strategy.IPV4?"UseIPv4":settings.strategy==DnsSettings.Strategy.IPV6?"UseIPv6":"UseIP";
            root.put("dns",new JSONObject().put("servers",servers).put("hosts",hosts)
                .put("queryStrategy",strategy).put("disableFallbackIfMatch",true));
            JSONArray out=root.getJSONArray("outbounds");
            // Replace old DNS helper rather than introduce duplicate tags.
            JSONArray kept=new JSONArray();
            for(int i=0;i<out.length();i++)if(!"vpn-dns".equals(out.getJSONObject(i).optString("tag")))kept.put(out.getJSONObject(i));
            JSONArray dnsRules=new JSONArray();
            for(RoutingSettings.Rule rule:domainRules)if(rule.action==RoutingSettings.Action.BLOCK)
                dnsRules.put(new JSONObject().put("action","return").put("rCode",3)
                    .put("domain",arr(xdomain(rule,geo))));
            // Xray's built-in default already hijacks A/AAAA and returns an
            // empty answer for other types. Use that native default rather
            // than duplicating it with a catch-all rule.
            // Explicit block rules above remain in effect.
            JSONObject dnsOutbound=new JSONObject().put("protocol","dns").put("tag","vpn-dns");
            if(dnsRules.length()>0) dnsOutbound.put("settings",new JSONObject().put("rules",dnsRules));
            kept.put(dnsOutbound);
            if(BuildConfig.QA_PROXY_FIXTURE) root.put("log",new JSONObject().put("loglevel","debug"));
            root.put("outbounds",kept);
            JSONObject route=root.optJSONObject("routing");
            if(route==null){route=new JSONObject();root.put("routing",route);}
            JSONArray previous=route.optJSONArray("rules");
            JSONArray rules=new JSONArray().put(xroute("dns-remote","proxy"));
            if(settings.split)rules.put(xroute("dns-domestic","direct"));
            rules.put(xroute("tun","vpn-dns").put("port","53"));
            if(previous!=null)for(int i=0;i<previous.length();i++)rules.put(previous.get(i));
            route.put("rules",rules);
        } else {
            return compileSing(base,routing,settings,settings.split,settings.domestic,false,false);
        }
        return root.toString();
    }

    /**
     * Automatic operator DNS follows domain rules and the explicitly chosen
     * fallback. IP/port-only rules route data after DNS, not DNS names.
     * App ownership is not guaranteed at DNS time: keep VPN DNS with app rules.
     * Preserve conservative behavior for explicitly configured split DNS.
     */
    private static String compileSing(String base,RoutingSettings routing,DnsSettings settings,boolean split,
                                      DnsSettings.Endpoint domestic,boolean byeDpiAvailable,boolean operatorPolicy)
            throws JSONException {
        JSONObject root=new JSONObject(base);
        JSONObject old=root.getJSONObject("dns");
        JSONArray previous=old.getJSONArray("servers"),servers=new JSONArray();
        for(int i=0;i<previous.length();i++){
            JSONObject server=previous.getJSONObject(i);
            if("bootstrap".equals(server.optString("tag")))servers.put(server);
        }
        servers.put(sserver(settings.remote,"vpn-dns","proxy"));
        JSONArray rules=new JSONArray();
        List<RoutingSettings.Rule> effective=routing.effectiveRules();
        for(RoutingSettings.Rule rule:effective)if(domainRule(rule)&&rule.action==RoutingSettings.Action.BLOCK)
            rules.put(sdomain(rule).put("action","reject"));
        if(!settings.hosts.isEmpty()){
            JSONObject hosts=new JSONObject();
            for(Map.Entry<String,List<String>> e:settings.hosts.entrySet())hosts.put(e.getKey(),new JSONArray(e.getValue()));
            servers.put(new JSONObject().put("type","hosts").put("tag","user-hosts").put("predefined",hosts));
            rules.put(new JSONObject().put("domain",new JSONArray(new ArrayList<>(settings.hosts.keySet())))
                .put("action","route").put("server","user-hosts"));
        }
        boolean ambiguous=routing.hasAppRules();
        boolean directDns=false;
        if(split){
            // An explicit UDP exception may require VPN even when
            // the normal domain route is direct. Do not send its name out
            // via the ordinary network; UDP-only Block is not a DNS block.
            for(RoutingSettings.Rule rule:routing.activeUdpRules()){
                if(localRoute(rule.action,byeDpiAvailable))continue;
                if(domainRule(rule))rules.put(sdomain(rule).put("action","route").put("server","vpn-dns"));
                else if(!operatorPolicy)ambiguous=true;
            }
            // effectiveRules has the same country exact-match ordering as
            // RoutingManager. App ownership is conservatively handled above.
            for(RoutingSettings.Rule rule:effective){
                if(!domainRule(rule)){
                    if(!operatorPolicy&&!localRoute(rule.action,byeDpiAvailable))ambiguous=true;
                    // IP/port matches are evaluated on data, not DNS names.
                    continue;
                }
                if(rule.action==RoutingSettings.Action.BLOCK)continue;
                boolean direct=domestic!=null&&localRoute(rule.action,byeDpiAvailable)&&!ambiguous;
                directDns|=direct;
                rules.put(sdomain(rule).put("action","route").put("server",direct?"domestic-dns":"vpn-dns"));
            }
        }
        boolean directFinal=split&&domestic!=null&&!ambiguous&&localRoute(routing.fallback(),byeDpiAvailable);
        if(directDns||directFinal){
            // The pinned core rejects a detour to the empty direct outbound.
            // No detour uses the protected direct dialer; keep remote DNS
            // explicitly detoured via proxy and never retry it via Direct.
            // Preserve server ordering for existing custom split configs.
            JSONArray ordered=new JSONArray();
            for(int i=0;i<servers.length();i++){
                JSONObject server=servers.getJSONObject(i);
                ordered.put(server);
                if("vpn-dns".equals(server.optString("tag")))
                    ordered.put(sserver(domestic,"domestic-dns",null));
            }
            servers=ordered;
        }
        if(settings.fake){
            servers.put(new JSONObject().put("type","fakeip").put("tag","fake-dns")
                .put("inet4_range","198.18.0.0/15").put("inet6_range","fc00::/18"));
            rules.put(new JSONObject().put("query_type",new JSONArray().put("A").put("AAAA"))
                .put("action","route").put("server","fake-dns"));
        }
        JSONObject dns=new JSONObject().put("servers",servers).put("rules",rules)
            .put("final",directFinal?"domestic-dns":"vpn-dns");
        if(settings.strategy!=DnsSettings.Strategy.AUTO)
            dns.put("strategy",settings.strategy==DnsSettings.Strategy.IPV4?"ipv4_only":"ipv6_only");
        root.put("dns",dns);
        return root.toString();
    }
    static String standaloneOperatorDns(String config,boolean xray,DnsSettings.Endpoint operator)throws JSONException,java.io.IOException{
        if(operator==null)throw new java.io.IOException("ByeDPI: DNS текущей сети недоступен");
        JSONObject root=new JSONObject(config);
        if(xray){
            JSONObject dns=root.getJSONObject("dns");
            dns.put("servers",new JSONArray().put(xserver(operator,"byedpi-dns")));
            // DNS is independent of the chosen UDP strategy, and must not
            // use the TCP-only local SOCKS outbound or the remote VPN.
            root.getJSONArray("outbounds").put(new JSONObject().put("protocol","freedom").put("tag","operator-dns-direct"));
            JSONArray rules=root.getJSONObject("routing").getJSONArray("rules");
            JSONArray updated=new JSONArray().put(xroute("byedpi-dns","operator-dns-direct"));
            for(int i=0;i<rules.length();i++)updated.put(rules.get(i));
            root.getJSONObject("routing").put("rules",updated);
        }else{
            JSONObject dns=root.getJSONObject("dns");
            JSONArray existing=dns.getJSONArray("servers"),updated=new JSONArray();
            for(int i=0;i<existing.length();i++){
                JSONObject server=existing.getJSONObject(i);
                updated.put("vpn-dns".equals(server.optString("tag"))?sserver(operator,"vpn-dns",null):server);
            }
            dns.put("servers",updated);
        }
        return root.toString();
    }
    private static boolean localRoute(RoutingSettings.Action action,boolean byeDpiAvailable){
        return action==RoutingSettings.Action.DIRECT||(byeDpiAvailable&&action==RoutingSettings.Action.BYEDPI);
    }
    static String singPolicySummary(String config)throws JSONException{
        JSONObject dns=new JSONObject(config).getJSONObject("dns");
        JSONArray rules=dns.optJSONArray("rules");
        int direct=0,remote=0,blocked=0;
        if(rules!=null)for(int i=0;i<rules.length();i++){
            JSONObject rule=rules.getJSONObject(i);
            if("domestic-dns".equals(rule.optString("server")))direct++;
            else if("vpn-dns".equals(rule.optString("server")))remote++;
            else if("reject".equals(rule.optString("action")))blocked++;
        }
        StringBuilder endpoints=new StringBuilder();
        JSONArray servers=dns.optJSONArray("servers");
        if(servers!=null)for(int i=0;i<servers.length();i++){
            JSONObject server=servers.getJSONObject(i);
            String tag=server.optString("tag");
            if(!"domestic-dns".equals(tag)&&!"vpn-dns".equals(tag))continue;
            endpoints.append(" · ").append("domestic-dns".equals(tag)?"Local":"VPN").append(": ")
                .append(server.optString("type")).append(" ").append(server.optString("server"))
                .append(":").append(server.optInt("server_port")).append(" / ").append(server.optString("detour","Direct"));
        }
        return "sing-box · DNS (конфигурация): Direct/ByeDPI "+direct+" · VPN "+remote+
            " · запрет "+blocked+" · остальные "+("domestic-dns".equals(dns.optString("final"))?"Direct/ByeDPI":"VPN")+endpoints;
    }
}
