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
        // The native TCP DNS client supplies length-prefixed messages.
        // The corresponding internal DNS route adds verified TLS for DoT.
        String address=e.type.equals("udp")?e.host:e.type.equals("tls")?"tcp"+e.address().substring(3):e.address();
        JSONObject j=new JSONObject().put("address",address).put("tag",tag).put("finalQuery",true);
        if(e.type.equals("udp"))j.put("port",e.port);
        return j;
    }
    /** Apply the inherited VPN resolver only to an already validated, isolated
     * loopback HTTP check. Resolve the CONNECT destination in the core while
     * leaving the original HTTPS hostname/SNI and proxy endpoint unchanged.
     * Explicit network DNS uses Direct; other VPN resolvers use the proxy. */
    static String compileScanProxy(String standalone,boolean xray,DnsSettings settings,
                                   DnsSettings.Endpoint operator)throws JSONException,java.io.IOException{
        if(!settings.enabled)return standalone;
        settings=settings.withSplit(false).resolveVpnNetwork(operator);
        if(settings.fake)throw new IllegalArgumentException("FakeDNS требует проверку через TUN");
        JSONObject input=new JSONObject(standalone);
        JSONArray inbounds=input.getJSONArray("inbounds");
        if(inbounds.length()!=1||!"scan-http".equals(inbounds.getJSONObject(0).optString("tag"))
            ||!"http".equals(inbounds.getJSONObject(0).optString(xray?"protocol":"type")))
            throw new JSONException("Expected isolated scan HTTP inbound");
        JSONObject root=new JSONObject(compile(standalone,xray,RoutingSettings.defaults(),settings,null));
        if(xray){
            JSONArray previous=root.getJSONArray("outbounds"),out=new JSONArray();
            JSONObject primary=previous.getJSONObject(0);
            if(!"proxy".equals(primary.optString("tag")))throw new JSONException("Expected scan proxy outbound");
            // Keep the chain, but DNS hijacking is not needed without a TUN.
            for(int i=0;i<previous.length();i++){
                JSONObject item=previous.getJSONObject(i);
                if(!"vpn-dns".equals(item.optString("tag")))out.put(item);
            }
            // DnsSettings.Endpoint only accepts literal IP upstreams, so
            // their requests never trigger target-domain resolution. Use one
            // proxy instance (including stateful WireGuard/Mux), not a clone.
            String strategy=settings.strategy==DnsSettings.Strategy.IPV4?"ForceIPv4":
                settings.strategy==DnsSettings.Strategy.IPV6?"ForceIPv6":"ForceIP";
            primary.put("targetStrategy",strategy);
            root.put("outbounds",out);
            root.put("routing",new JSONObject().put("rules",new JSONArray()
                .put(xroute("dns-remote",primaryXTarget(root,settings)))
                .put(xroute("scan-http","proxy"))));
        }else{
            // Keep the existing bootstrap resolver for the VPN endpoint and
            // ECH, but resolve scan traffic via VPN DNS or the user's Hosts.
            // No server override here: that would skip DNS routing/Hosts.
            JSONObject route=root.getJSONObject("route");
            if(!"proxy".equals(route.optString("final")))throw new JSONException("Expected proxy-only route");
            route.put("rules",new JSONArray().put(new JSONObject()
                .put("inbound","scan-http").put("action","resolve")));
        }
        return root.toString();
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
        settings=settings.resolveVpnNetwork(operatorDns);
        // Xray's TUN owner can select a dedicated raw DNS outbound. Its
        // shared native DNS client remains responsible for encrypted DNS.
        if(xray&&settings.enabled&&!settings.fake&&routing.hasAppRules())
            return compileXrayOwnerPolicy(base,routing,settings,geo,operatorDns,automaticSplitAllowed);
        // The pinned sing-box DNS hijacker preserves TUN process metadata.
        if(!xray&&!settings.fake&&(routing.hasAppRules()||hasTransportDnsRules(routing)))
            return compileSingOwnerPolicy(base,routing,settings.enabled?settings:settings.livePolicy(),
                operatorDns,automaticSplitAllowed);

        // Default sing-box DNS follows unambiguous domain routing. A disabled
        // custom DNS switch must not keep all direct traffic on VPN DNS.
        // Do not alter full VPN, preflight, or explicitly configured DNS.
        if(automaticSplitAllowed&&!xray&&!settings.enabled&&routing.mode!=RoutingSettings.Mode.GLOBAL){
            settings.validate(routing);
            return compileSing(base,routing,DnsSettings.defaults(),true,operatorDns,byeDpiAvailable,true);
        }
        if(settings.enabled&&(settings.split||automaticSplitAllowed&&canAutoSplit(routing,settings,byeDpiAvailable)))
            return compileSelected(base,xray,routing,settings,geo,operatorDns,automaticSplitAllowed);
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
            if(i==1)rules.put(xroute("dns-remote-backup",xDnsTarget(root,new Choice(settings.domestic,"proxy"),"dns-remote-backup")));
        }
        root.getJSONObject("routing").put("rules",rules);
        return root.toString();
    }
    /** Only classify DNS when the destination domain determines the data route.
     * App ownership and IP/port-only VPN/Block rules cannot safely select local DNS. */
    static boolean canAutoSplit(RoutingSettings routing,DnsSettings settings,boolean byeDpiAvailable){
        if(settings.fake||routing.hasAppRules())return false;
        if(routing.activeUdpRules().stream().anyMatch(r->r.action!=RoutingSettings.Action.DIRECT))return false;
        boolean local=localRoute(routing.fallback(),byeDpiAvailable);
        for(RoutingSettings.Rule r:routing.effectiveRules()){
            if(!domainRule(r)&&r.action!=RoutingSettings.Action.DIRECT)return false;
            // Without an active ByeDPI path these rules are blocked by the data router.
            if(r.action==RoutingSettings.Action.BYEDPI&&!byeDpiAvailable)continue;
            if(domainRule(r)&&localRoute(r.action,byeDpiAvailable))local=true;
        }
        return local;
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
        return RoutingSettings.xDomain(r);
    }
    private static JSONObject sdomain(RoutingSettings.Rule r)throws JSONException{
        return new JSONObject().put(r.kind==RoutingSettings.Kind.GEOSITE?"rule_set":RoutingSettings.singDomainKey(r),
            arr(r.kind==RoutingSettings.Kind.GEOSITE?"geosite-"+r.value:RoutingSettings.singDomainValue(r)));
    }
    static String compile(String base,boolean xray,RoutingSettings routing,DnsSettings settings,GeoStore.Snapshot geo) throws JSONException,java.io.IOException {
        settings.validate(routing);
        if(!settings.enabled)return base;
        settings.requireResolvedNetwork();
        if(settings.split)return compileSelected(base,xray,routing,settings,geo,null,true);
        if(!settings.supports(xray)) throw new IllegalArgumentException("DNS: выбранное ядро не поддерживает FakeDNS");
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
            JSONObject remote=xserver(settings.vpnEndpoint(),"dns-remote");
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
            JSONArray rules=new JSONArray().put(xroute("dns-remote",primaryXTarget(root,settings)));
            if(settings.split)rules.put(xroute("dns-domestic",xDnsTarget(root,new Choice(settings.domestic,"direct"),"dns-domestic")));
            rules.put(xroute("tun","vpn-dns").put("port","53"));
            if(previous!=null)for(int i=0;i<previous.length();i++)rules.put(previous.get(i));
            route.put("rules",rules);
        } else {
            return compileSing(base,routing,settings,settings.split,settings.domestic,false,false);
        }
        return root.toString();
    }

    // Per-route DNS choices are independent of the data route. Only explicit
    // VPN DNS travels through the authenticated remote proxy; network DNS
    // uses the ordinary network. Custom/public ByeDPI DNS uses the TCP hop.
    private static final class Choice {
        final DnsSettings.Endpoint endpoint; final String target;
        Choice(DnsSettings.Endpoint endpoint,String target){this.endpoint=endpoint;this.target=target;}
    }
    private static Choice choice(DnsSettings settings,RoutingSettings.Action action,boolean vpn,
                                 DnsSettings.Endpoint operator,boolean allowLocal,String byeTag,boolean xray)throws java.io.IOException{
        if(action==RoutingSettings.Action.BLOCK)action=RoutingSettings.Action.PROXY;
        if(action==RoutingSettings.Action.PROXY){
            if(!vpn)throw new java.io.IOException("DNS VPN недоступен без VPN");
            settings.requireResolvedNetwork();
            return primaryChoice(settings);
        }
        boolean bye=action==RoutingSettings.Action.BYEDPI;
        DnsSettings.Source source=bye?settings.byeDpiSource:settings.directSource;
        if(source==DnsSettings.Source.AUTO)source=DnsSettings.Source.NETWORK;
        if(source==DnsSettings.Source.VPN){
            if(!vpn)throw new java.io.IOException("DNS VPN недоступен без VPN");
            // DNS VPN is an explicit tunneled choice, even if the primary profile selects network DNS.
            return settings.vpnNetworkDirect()?new Choice(new DnsSettings.Endpoint(DnsSettings.DEFAULT_VPN_DNS),"proxy"):primaryChoice(settings);
        }
        if(!allowLocal)throw new java.io.IOException("Локальный DNS недоступен в Lockdown");
        DnsSettings.Endpoint endpoint;
        String target;
        if(source==DnsSettings.Source.NETWORK){
            if(operator==null)throw new java.io.IOException("DNS текущей сети недоступен");
            endpoint=operator;target="direct";
        }else{
            endpoint=source.endpoint(bye?settings.byeDpi:settings.domestic);
            target=bye?byeTag:"direct";
            if(bye&&(target==null||"udp".equals(endpoint.type)))
                throw new java.io.IOException("DNS через ByeDPI требует TCP/HTTPS и активный TCP-переход");
        }
        return new Choice(endpoint,target);
    }
    private static Choice primaryChoice(DnsSettings settings){
        return new Choice(settings.vpnEndpoint(),settings.vpnNetworkDirect()?"direct":"proxy");
    }
    private static boolean samePrimary(Choice choice,DnsSettings settings){
        Choice primary=primaryChoice(settings);
        return choice.target.equals(primary.target)&&choice.endpoint.address().equals(primary.endpoint.address());
    }
    private static String primaryXTarget(JSONObject root,DnsSettings settings)throws JSONException{
        return xDnsTarget(root,primaryChoice(settings),"dns-remote");
    }
    private static boolean hasOutbound(JSONObject root,String tag)throws JSONException{
        JSONArray out=root.getJSONArray("outbounds");
        for(int i=0;i<out.length();i++)if(tag.equals(out.getJSONObject(i).optString("tag")))return true;
        return false;
    }
    private static String tag(RoutingSettings.Action action,boolean xray){
        if(action==RoutingSettings.Action.PROXY)return xray?"dns-remote":"vpn-dns";
        return action==RoutingSettings.Action.DIRECT?"dns-route-direct":"dns-route-byedpi";
    }
    private static String addXTarget(JSONObject root,Choice choice)throws JSONException{
        if(!"direct".equals(choice.target))return choice.target;
        // Dedicated protected freedom outbound: DNS must not enter data rules.
        if(!hasOutbound(root,"dns-source-direct"))
            root.getJSONArray("outbounds").put(new JSONObject().put("protocol","freedom").put("tag","dns-source-direct"));
        return "dns-source-direct";
    }
    // TLS wraps the TCP stream before it enters the selected outbound.
    // The literal resolver IP is the certificate identity; no bootstrap or
    // insecure mode is introduced. Only internal DNS rules use these tags.
    private static String xDnsTarget(JSONObject root,Choice choice,String dnsTag)throws JSONException{
        String target=addXTarget(root,choice);
        if(!"tls".equals(choice.endpoint.type))return target;
        if(!hasOutbound(root,target))throw new JSONException("DoT: DNS outbound unavailable: "+target);
        String dotTag="dns-dot-"+dnsTag;
        JSONObject outbound=new JSONObject().put("protocol","freedom").put("tag",dotTag)
            .put("settings",new JSONObject())
            .put("streamSettings",new JSONObject().put("network","tcp").put("security","tls")
                .put("tlsSettings",new JSONObject().put("serverName",choice.endpoint.host)
                    .put("allowInsecure",false).put("minVersion","1.2"))
                .put("sockopt",new JSONObject().put("dialerProxy",target)));
        JSONArray out=root.getJSONArray("outbounds");
        for(int i=0;i<out.length();i++){
            if(dotTag.equals(out.getJSONObject(i).optString("tag"))){
                out.put(i,outbound);return dotTag;
            }
        }
        out.put(outbound);
        return dotTag;
    }
    private static void removeDotOutbounds(JSONObject root)throws JSONException{
        JSONArray old=root.getJSONArray("outbounds"),kept=new JSONArray();
        for(int i=0;i<old.length();i++){
            JSONObject outbound=old.getJSONObject(i);
            if(!outbound.optString("tag").startsWith("dns-dot-"))kept.put(outbound);
        }
        root.put("outbounds",kept);
    }
    private static DnsSettings unsplit(DnsSettings settings){
        return settings.withSplit(false);
    }
    private static String compileSelected(String base,boolean xray,RoutingSettings routing,DnsSettings settings,
                                          GeoStore.Snapshot geo,DnsSettings.Endpoint operator,boolean allowLocal)
            throws JSONException,java.io.IOException{
        settings.validate(routing);
        if(!settings.supports(xray))throw new java.io.IOException("DNS: выбранное ядро не поддерживает настройку");
        // Keep existing DNS hijack, hosts, block and bootstrap configuration.
        JSONObject root=new JSONObject(compile(base,xray,routing,unsplit(settings),geo));
        JSONObject dns=root.getJSONObject("dns");
        String byeTag=hasOutbound(root,"byedpi")?"byedpi":null;
        List<RoutingSettings.Rule> domains=new ArrayList<>();
        for(RoutingSettings.Rule rule:routing.effectiveRules()){
            if(domainRule(rule)){if(rule.action!=RoutingSettings.Action.BLOCK)domains.add(rule);}
            else if(rule.action!=RoutingSettings.Action.DIRECT)
                throw new java.io.IOException("Раздельный DNS: IP/порт/приложение не определяют DNS-маршрут до разрешения имени");
        }
        Map<RoutingSettings.Action,Choice> choices=new LinkedHashMap<>();
        Set<RoutingSettings.Action> actions=new LinkedHashSet<>();
        for(RoutingSettings.Rule rule:domains)actions.add(rule.action);
        actions.add(routing.fallback());
        for(RoutingSettings.Action action:actions)
            choices.put(action,choice(settings,action==RoutingSettings.Action.BYEDPI&&byeTag==null&&settings.byeDpiSource!=DnsSettings.Source.NETWORK?RoutingSettings.Action.PROXY:action,true,operator,allowLocal,byeTag,xray));
        // Share the VPN resolver when a local data route explicitly selects it.
        Map<RoutingSettings.Action,String> tags=new EnumMap<>(RoutingSettings.Action.class);
        for(Map.Entry<RoutingSettings.Action,Choice> entry:choices.entrySet()){
            Choice c=entry.getValue();
            tags.put(entry.getKey(),samePrimary(c,settings)
                ?tag(RoutingSettings.Action.PROXY,xray):tag(entry.getKey(),xray));
        }
        if(xray){
            JSONArray servers=new JSONArray(),routes=new JSONArray();
            String finalTag=tags.get(routing.fallback());
            Map<String,Choice> unique=new LinkedHashMap<>();
            for(Map.Entry<RoutingSettings.Action,Choice> entry:choices.entrySet())
                unique.put(tags.get(entry.getKey()),entry.getValue());
            // Preserve domain rule priority; only merge adjacent-equivalent VPN
            // choices when every route uses the same resolver.
            if(unique.size()==1){
                servers.put(xserver(unique.get(finalTag).endpoint,finalTag));
            }else{
                for(RoutingSettings.Rule rule:domains)
                    servers.put(xserver(choices.get(rule.action).endpoint,tags.get(rule.action))
                        .put("domains",arr(xdomain(rule,geo))).put("skipFallback",true));
                servers.put(xserver(choices.get(routing.fallback()).endpoint,finalTag));
            }
            removeDotOutbounds(root);
            for(Map.Entry<String,Choice> entry:unique.entrySet())
                routes.put(xroute(entry.getKey(),xDnsTarget(root,entry.getValue(),entry.getKey())));
            JSONObject routingConfig=root.getJSONObject("routing");
            JSONArray previous=routingConfig.getJSONArray("rules");
            for(int i=0;i<previous.length();i++){
                JSONObject rule=previous.getJSONObject(i);
                JSONArray inbound=rule.optJSONArray("inboundTag");
                if(inbound!=null&&inbound.length()==1&&"dns-remote".equals(inbound.optString(0)))continue;
                routes.put(rule);
            }
            routingConfig.put("rules",routes);dns.put("servers",servers);
        }else{
            JSONArray servers=dns.getJSONArray("servers"),rules=dns.getJSONArray("rules");
            for(Map.Entry<RoutingSettings.Action,Choice> entry:choices.entrySet()){
                if("vpn-dns".equals(tags.get(entry.getKey())))continue;
                Choice c=entry.getValue();
                servers.put(sserver(c.endpoint,tags.get(entry.getKey()),"direct".equals(c.target)?null:c.target));
            }
            for(RoutingSettings.Rule rule:domains)
                rules.put(sdomain(rule).put("action","route").put("server",tags.get(rule.action)));
            dns.put("final",tags.get(routing.fallback()));
        }
        return root.toString();
    }
    /** Dedicated Xray DNS handlers are ordered before the catch-all TUN
     * DNS hijack. The native DNS client has no per-request owner context:
     * use the verified wire-format handler only for UDP/TCP upstreams. */
    static boolean xrayDnsRoute(JSONObject rule){
        String target=rule.optString("outboundTag");
        return "53".equals(rule.optString("port"))&&
            ("vpn-dns".equals(target)||target.startsWith("dns-owner-"));
    }
    private static JSONObject xdnsAction(String action,String domain)throws JSONException{
        JSONObject result=new JSONObject().put("action",action);
        if(domain!=null)result.put("domain",arr(domain));
        return result;
    }
    private static boolean systemDnsOwner(String pkg){
        return pkg.equals("android")||pkg.matches("com[.](android|google[.]android)[.](networkstack|resolv)([.].*)?");
    }
    private static String xrayOwnerServer(JSONObject root,RoutingSettings routing,DnsSettings settings,
                                           RoutingSettings.Action action,DnsSettings.Endpoint operator,
                                           boolean allowLocal,GeoStore.Snapshot geo,
                                           Map<RoutingSettings.Action,String> tags)throws JSONException,java.io.IOException{
        if(action==RoutingSettings.Action.PROXY||action!=RoutingSettings.Action.BLOCK&&!allowLocal)return "vpn-dns";
        if(tags.containsKey(action))return tags.get(action);
        String target="vpn-dns";
        if(action==RoutingSettings.Action.BLOCK){
            target="dns-owner-block";
            root.getJSONArray("outbounds").put(new JSONObject().put("protocol","dns").put("tag",target)
                .put("settings",new JSONObject().put("rules",new JSONArray()
                    .put(xdnsAction("return",null).put("rCode",5)))));
        }else if(allowLocal){
            Choice selected=null;
            try{
                selected=choice(settings,action,true,operator,true,hasOutbound(root,"byedpi")?"byedpi":null,true);
            }catch(java.io.IOException unavailable){
                DnsSettings.Source source=action==RoutingSettings.Action.BYEDPI?settings.byeDpiSource:settings.directSource;
                if(source==DnsSettings.Source.NETWORK)throw unavailable;
                android.util.Log.w("igLA-DNS","Xray DNS приложения: "+action+" — "+unavailable.getMessage()+"; используется основной DNS");
            }
            if(selected!=null&&!samePrimary(selected,settings)){
                DnsSettings.Endpoint endpoint=selected.endpoint;
                if("udp".equals(endpoint.type)||"tcp".equals(endpoint.type)){
                    target=action==RoutingSettings.Action.DIRECT?"dns-owner-direct":"dns-owner-byedpi";
                    JSONArray rules=new JSONArray();
                    // Ban and Hosts must still apply before raw forwarding.
                    for(RoutingSettings.Rule rule:routing.effectiveRules())
                        if(domainRule(rule)&&rule.action==RoutingSettings.Action.BLOCK)
                            rules.put(xdnsAction("return",xdomain(rule,geo)).put("rCode",3));
                    for(String name:settings.hosts.keySet())
                        rules.put(xdnsAction("hijack","full:"+name));
                    // A domain's later UDP route cannot be known at DNS time.
                    for(RoutingSettings.Rule rule:routing.activeUdpRules())
                        if(domainRule(rule))rules.put(xdnsAction("hijack",xdomain(rule,geo)));
                    switch(settings.strategy){
                        case IPV4:rules.put(xdnsAction("direct",null).put("qType","1"));break;
                        case IPV6:rules.put(xdnsAction("direct",null).put("qType","28"));break;
                        default:rules.put(xdnsAction("direct",null).put("qType","1,28"));break;
                    }
                    // Keep native behavior for non-address queries.
                    rules.put(xdnsAction("return",null));
                    // dialerProxy dispatches to the requested outbound for
                    // both UDP and TCP, with no ordinary-network fallback.
                    String detour=addXTarget(root,selected);
                    root.getJSONArray("outbounds").put(new JSONObject().put("protocol","dns").put("tag",target)
                        .put("settings",new JSONObject().put("rewriteAddress",endpoint.host)
                            .put("rewritePort",endpoint.port).put("rewriteNetwork",endpoint.type).put("rules",rules))
                        .put("streamSettings",new JSONObject().put("sockopt",new JSONObject().put("dialerProxy",detour))));
                }else if("https".equals(endpoint.type)||"tls".equals(endpoint.type)){
                    target=action==RoutingSettings.Action.DIRECT?"dns-owner-direct":"dns-owner-byedpi";
                    String upstream=target+"-upstream";
                    JSONObject dedicated=new JSONObject(root.getJSONObject("dns").toString());
                    dedicated.put("servers",new JSONArray().put(xserver(endpoint,upstream)));
                    dedicated.put("disableFallback",true);
                    dedicated.put("disableFallbackIfMatch",true);
                    JSONArray policy=new JSONArray();
                    for(RoutingSettings.Rule rule:routing.effectiveRules())
                        if(domainRule(rule)&&rule.action==RoutingSettings.Action.BLOCK)
                            policy.put(xdnsAction("return",xdomain(rule,geo)).put("rCode",3));
                    policy.put(xdnsAction("hijack",null).put("qType","1,28"));
                    policy.put(xdnsAction("return",null));
                    root.getJSONArray("outbounds").put(new JSONObject().put("protocol","dns").put("tag",target)
                        .put("settings",new JSONObject().put("dnsConfig",dedicated).put("rules",policy)));
                    JSONArray prior=root.getJSONObject("routing").getJSONArray("rules");
                    JSONArray updated=new JSONArray().put(xroute(upstream,xDnsTarget(root,selected,upstream)));
                    for(int i=0;i<prior.length();i++)updated.put(prior.getJSONObject(i));
                    root.getJSONObject("routing").put("rules",updated);
                }
            }
        }
        tags.put(action,target);
        return target;
    }
    private static String compileXrayOwnerPolicy(String base,RoutingSettings routing,DnsSettings settings,
                                                 GeoStore.Snapshot geo,DnsSettings.Endpoint operator,
                                                 boolean allowLocal)throws JSONException,java.io.IOException{
        settings=settings.withSplit(false);
        JSONObject root=new JSONObject(compile(base,true,routing,settings,geo));
        JSONObject route=root.getJSONObject("routing");
        JSONArray rules=new JSONArray();
        Map<RoutingSettings.Action,String> tags=new EnumMap<>(RoutingSettings.Action.class);
        List<RoutingSettings.Rule> udp=routing.activeUdpRules();
        boolean ambiguous=udp.stream().anyMatch(DnsManager::destinationOnly)||
            routing.effectiveRules().stream().anyMatch(r->destinationOnly(r)&&r.action==RoutingSettings.Action.BLOCK);
        Set<String> udpApps=new HashSet<>();
        for(RoutingSettings.Rule rule:udp)if(rule.kind==RoutingSettings.Kind.APP)udpApps.add(rule.value);
        // Only explicit, positively identified application rules can select
        // local DNS. Unknown, system and unmatched owners retain VPN DNS.
        Set<String> seen=new HashSet<>();
        List<RoutingSettings.Rule> apps=new ArrayList<>(routing.appRules());
        apps.sort(Comparator.comparingInt(r->r.action==RoutingSettings.Action.BLOCK?0:1));
        for(RoutingSettings.Rule rule:apps){
            if(systemDnsOwner(rule.value)||!seen.add(rule.value))continue;
            String selected=xrayOwnerServer(root,routing,settings,rule.action,operator,
                allowLocal&&!ambiguous&&!udpApps.contains(rule.value),geo,tags);
            if(!"vpn-dns".equals(selected))
                rules.put(xroute("tun",selected).put("port","53").put("user",arr(XrayAppRouting.PREFIX+rule.value)));
        }
        JSONArray old=route.getJSONArray("rules");
        for(int i=0;i<old.length();i++)rules.put(old.getJSONObject(i));
        route.put("rules",rules);
        return root.toString();
    }
    private static boolean destinationOnly(RoutingSettings.Rule rule){
        return !domainRule(rule)&&rule.kind!=RoutingSettings.Kind.APP;
    }
    private static boolean hasTransportDnsRules(RoutingSettings routing){
        return !routing.activeUdpRules().isEmpty()||routing.effectiveRules().stream().anyMatch(DnsManager::destinationOnly);
    }
    private static JSONObject appMatch(RoutingSettings.Rule rule)throws JSONException{
        return new JSONObject().put("package_name",arr(rule.value)).put("inbound","tun");
    }
    private static JSONObject dnsRoute(JSONObject match,String server)throws JSONException{
        return match.put("action","route").put("server",server);
    }
    private static String ownerServer(JSONObject root,JSONArray servers,DnsSettings settings,
                                      RoutingSettings.Action action,DnsSettings.Endpoint operator,boolean localAllowed,
                                      boolean ambiguous,Map<RoutingSettings.Action,String> tags)throws JSONException,java.io.IOException{
        if(action==RoutingSettings.Action.PROXY||!localAllowed||ambiguous)return "vpn-dns";
        if(tags.containsKey(action))return tags.get(action);
        String byeTag=hasOutbound(root,"byedpi")?"byedpi":null;
        // Custom ByeDPI DNS needs an active TCP hop. If only per-rule hops
        // exist, retain VPN DNS rather than silently choosing ordinary DNS.
        if(action==RoutingSettings.Action.BYEDPI&&byeTag==null&&
            settings.byeDpiSource!=DnsSettings.Source.NETWORK&&settings.byeDpiSource!=DnsSettings.Source.AUTO&&
            settings.byeDpiSource!=DnsSettings.Source.VPN)return "vpn-dns";
        Choice selected=choice(settings,action,true,operator,true,byeTag,false);
        String selectedTag=samePrimary(selected,settings)
            ?"vpn-dns":tag(action,false);
        if(!"vpn-dns".equals(selectedTag))
            servers.put(sserver(selected.endpoint,selectedTag,"direct".equals(selected.target)?null:selected.target));
        tags.put(action,selectedTag);
        return selectedTag;
    }
    /** Only the TUN owner can select per-app DNS. A DNS packet cannot reveal
     * the port, IP or protocol of a subsequent application connection. */
    private static String compileSingOwnerPolicy(String base,RoutingSettings routing,DnsSettings settings,
                                                 DnsSettings.Endpoint operator,boolean localAllowed)
            throws JSONException,java.io.IOException{
        settings.withSplit(false).validate(routing);
        JSONObject root=new JSONObject(compileSing(base,routing,settings,false,operator,false,false));
        JSONObject dns=root.getJSONObject("dns");
        JSONArray servers=dns.getJSONArray("servers"),oldRules=dns.getJSONArray("rules"),rules=new JSONArray();
        List<RoutingSettings.Rule> effective=routing.effectiveRules();
        boolean appRules=routing.hasAppRules();
        Map<RoutingSettings.Action,String> tags=new EnumMap<>(RoutingSettings.Action.class);
        // Global domain bans and application bans precede Hosts and DNS routing.
        for(RoutingSettings.Rule rule:effective){
            if(rule.action!=RoutingSettings.Action.BLOCK)continue;
            if(domainRule(rule))rules.put(sdomain(rule).put("action","reject"));
        }
        if(appRules){
            // Android's shared/system resolver is not the calling app.
            // The platform bridge omits ambiguous UIDs; these well-known
            // resolver identities must not be mistaken for a known owner.
            rules.put(dnsRoute(new JSONObject().put("inbound","tun").put("package_name_regex",
                arr("^(android|com[.](android|google[.]android)[.](networkstack|resolv)([.].*)?)$")),"vpn-dns"));
            for(RoutingSettings.Rule rule:routing.appRules())
                if(rule.action==RoutingSettings.Action.BLOCK)rules.put(appMatch(rule).put("action","reject"));
        }
        for(int i=0;i<oldRules.length();i++){
            JSONObject rule=oldRules.getJSONObject(i);
            if("user-hosts".equals(rule.optString("server")))rules.put(rule);
        }
        boolean udpDestination=false;
        for(RoutingSettings.Rule rule:routing.activeUdpRules()){
            // A UDP-only ban is not a domain ban: TCP may still be allowed.
            // Any transport-dependent route may disagree with the normal
            // route. Never infer a later data transport from DNS over UDP.
            if(destinationOnly(rule)){udpDestination=true;continue;}
            JSONObject match=rule.kind==RoutingSettings.Kind.APP?appMatch(rule):sdomain(rule);
            rules.put(dnsRoute(match,"vpn-dns"));
        }
        boolean blockedDestination=effective.stream().anyMatch(r->destinationOnly(r)&&r.action==RoutingSettings.Action.BLOCK);
        boolean ambiguousDestination=udpDestination||effective.stream().anyMatch(DnsManager::destinationOnly);
        if(appRules){
            for(RoutingSettings.Rule rule:routing.appRules()){
                if(rule.action==RoutingSettings.Action.BLOCK)continue;
                rules.put(dnsRoute(appMatch(rule),ownerServer(root,servers,settings,rule.action,operator,localAllowed,
                    udpDestination||blockedDestination,tags)));
            }
        }
        for(RoutingSettings.Rule rule:effective){
            if(!domainRule(rule)||rule.action==RoutingSettings.Action.BLOCK)continue;
            JSONObject match=sdomain(rule);
            if(appRules)match.put("inbound","tun").put("package_name_regex",arr(".+"));
            rules.put(dnsRoute(match,ownerServer(root,servers,settings,rule.action,operator,localAllowed,
                ambiguousDestination,tags)));
        }
        RoutingSettings.Action fallback=routing.fallback();
        if(appRules){
            JSONObject known=new JSONObject().put("inbound","tun").put("package_name_regex",arr(".+"));
            if(fallback==RoutingSettings.Action.BLOCK)rules.put(known.put("action","reject"));
            else rules.put(dnsRoute(known,ownerServer(root,servers,settings,fallback,operator,localAllowed,
                ambiguousDestination,tags)));
            // Missing owner, internal DNS and system requests stay on VPN.
            dns.put("final","vpn-dns");
        }else if(fallback==RoutingSettings.Action.BLOCK){
            rules.put(new JSONObject().put("inbound","tun").put("action","reject"));
            dns.put("final","vpn-dns");
        }else dns.put("final",ownerServer(root,servers,settings,fallback,operator,localAllowed,ambiguousDestination,tags));
        // In the pinned 1.14 core DNS cache keys already include transport tag.
        dns.put("rules",rules);
        return root.toString();
    }

    /** Local-only DNS: the VPN source is explicitly unavailable, not a
     * fallback to operator DNS. Preserve block/Hosts and the selected family. */
    static String compileLocal(String base,boolean xray,RoutingSettings routing,DnsSettings settings,
                               GeoStore.Snapshot geo,DnsSettings.Endpoint operator,RoutingSettings.Action action,
                               String byeTag)throws JSONException,java.io.IOException{
        if(!settings.enabled)return standaloneOperatorDns(base,xray,operator);
        if(settings.fake)throw new java.io.IOException("FakeDNS недоступен в локальном режиме без VPN");
        // Select the local resolver before compiling. The unused VPN resolver
        // may be DoT, network DNS or another incompatible source.
        DnsSettings.Source source=action==RoutingSettings.Action.BYEDPI?settings.byeDpiSource:settings.directSource;
        if(source==DnsSettings.Source.VPN)throw new java.io.IOException("DNS VPN недоступен без VPN");
        DnsSettings.Endpoint local=source.needsNetwork(false)?operator:
            source.endpoint(action==RoutingSettings.Action.BYEDPI?settings.byeDpi:settings.domestic);
        if(local==null)throw new java.io.IOException("DNS текущей сети недоступен");
        String target=action==RoutingSettings.Action.BYEDPI&&!source.needsNetwork(false)&&!"udp".equals(local.type)?byeTag:"direct";
        if(target==null)throw new java.io.IOException("DNS через ByeDPI требует активный TCP-переход");
        Choice c=new Choice(local,target);
        DnsSettings effective=new DnsSettings(true,false,false,local.address(),local.address(),
            settings.strategy,settings.hostText(),DnsSettings.Source.CUSTOM,DnsSettings.Source.CUSTOM,
            local.address(),true,DnsSettings.Source.CUSTOM);
        JSONObject root=new JSONObject(compile(base,xray,routing,effective,geo));
        JSONObject dns=root.getJSONObject("dns");
        if(xray){
            dns.put("servers",new JSONArray().put(xserver(c.endpoint,"dns-remote")));
            JSONArray previous=root.getJSONObject("routing").getJSONArray("rules");
            removeDotOutbounds(root);
            JSONArray rules=new JSONArray().put(xroute("dns-remote",xDnsTarget(root,c,"dns-remote")));
            for(int i=0;i<previous.length();i++){
                JSONObject rule=previous.getJSONObject(i);
                JSONArray inbound=rule.optJSONArray("inboundTag");
                if(inbound!=null&&inbound.length()==1&&"dns-remote".equals(inbound.optString(0)))continue;
                rules.put(rule);
            }
            root.getJSONObject("routing").put("rules",rules);
        }else{
            JSONArray previous=dns.getJSONArray("servers"),servers=new JSONArray();
            for(int i=0;i<previous.length();i++){
                JSONObject server=previous.getJSONObject(i);
                servers.put("vpn-dns".equals(server.optString("tag"))?
                    sserver(c.endpoint,"vpn-dns","direct".equals(c.target)?null:c.target):server);
            }
            dns.put("servers",servers);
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
            if(java.util.Arrays.asList("bootstrap","ech-bootstrap").contains(server.optString("tag")))servers.put(server);
        }
        servers.put(sserver(settings.vpnEndpoint(),"vpn-dns",settings.vpnNetworkDirect()?null:"proxy"));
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
        String primaryRoute="VPN";
        JSONArray configured=dns.optJSONArray("servers");
        if(configured!=null)for(int i=0;i<configured.length();i++){
            JSONObject server=configured.getJSONObject(i);
            if("vpn-dns".equals(server.optString("tag"))&&!server.has("detour"))primaryRoute="Direct";
        }
        int direct=0,bye=0,remote=0,blocked=0;
        if(rules!=null)for(int i=0;i<rules.length();i++){
            JSONObject rule=rules.getJSONObject(i);
            if("domestic-dns".equals(rule.optString("server"))||"dns-route-direct".equals(rule.optString("server")))direct++;
            else if("dns-route-byedpi".equals(rule.optString("server")))bye++;
            else if("vpn-dns".equals(rule.optString("server"))){if("Direct".equals(primaryRoute))direct++;else remote++;}
            else if("reject".equals(rule.optString("action")))blocked++;
        }
        StringBuilder endpoints=new StringBuilder();
        JSONArray servers=dns.optJSONArray("servers");
        if(servers!=null)for(int i=0;i<servers.length();i++){
            JSONObject server=servers.getJSONObject(i);
            String tag=server.optString("tag");
            if(!Arrays.asList("domestic-dns","vpn-dns","dns-route-direct","dns-route-byedpi").contains(tag))continue;
            endpoints.append(" · ").append("vpn-dns".equals(tag)?primaryRoute:"dns-route-byedpi".equals(tag)?"ByeDPI":"Direct").append(": ")
                .append(server.optString("type")).append(" ").append(server.optString("server"))
                .append(":").append(server.optInt("server_port")).append(" / ").append(server.optString("detour","Direct"));
        }
        String fallback=dns.optString("final");
        return "sing-box · DNS (конфигурация): Direct "+direct+" · ByeDPI "+bye+" · VPN "+remote+
            " · запрет "+blocked+" · остальные "+("dns-route-byedpi".equals(fallback)?"ByeDPI":
                Arrays.asList("domestic-dns","dns-route-direct").contains(fallback)?"Direct":primaryRoute)+endpoints;
    }
}

