package pro.igla.vpn;
import org.json.*;
import java.util.*;

/** Live DNS only: scanner/preflight keep their existing known-good configs. */
final class DnsManager {
    static final String XRAY_TUN_DNS="192.0.2.53"; // synthetic address, never a real resolver
    private DnsManager() {}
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
    static String compile(String base,boolean xray,RoutingSettings routing,DnsSettings settings) throws JSONException {
        if(!settings.enabled)return base;
        settings.validate(routing);
        if(!settings.supports(xray)) throw new IllegalArgumentException("DNS: выбранное ядро не поддерживает DoT или FakeDNS");
        JSONObject root=new JSONObject(base);
        String fallback=settings.split&&routing.mode==RoutingSettings.Mode.SELECTED?"domestic":"remote";
        String matched=fallback.equals("remote")?"domestic":"remote";
        JSONArray domains=new JSONArray();
        for(String site:routing.sites)domains.put(xray?"domain:"+site:site);
        JSONArray servers=new JSONArray();
        JSONObject hosts=new JSONObject();
        for(Map.Entry<String,List<String>> e:settings.hosts.entrySet())hosts.put(e.getKey(),new JSONArray(e.getValue()));
        if(xray) {
            JSONObject remote=xserver(settings.remote,"dns-remote");
            JSONObject domestic=xserver(settings.domestic,"dns-domestic");
            if(settings.split) {
                JSONObject match=matched.equals("remote")?remote:domestic;
                match.put("domains",domains).put("skipFallback",true);
                servers.put(match);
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
            for(RoutingSettings.Rule rule:routing.effectiveRules())if(rule.action==RoutingSettings.Action.BLOCK &&
                    (rule.kind==RoutingSettings.Kind.DOMAIN||rule.kind==RoutingSettings.Kind.EXACT))
                dnsRules.put(new JSONObject().put("action","return").put("rCode",3)
                    .put("domain",arr((rule.kind==RoutingSettings.Kind.EXACT?"full:":"domain:")+rule.value)));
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
            JSONObject old=root.getJSONObject("dns");
            // Existing endpoint bootstrap is preserved; it is not a user-query fallback.
            JSONArray previous=old.getJSONArray("servers");
            for(int i=0;i<previous.length();i++) {
                JSONObject server=previous.getJSONObject(i);
                if("bootstrap".equals(server.optString("tag")))servers.put(server);
            }
            servers.put(sserver(settings.remote,"vpn-dns","proxy"));
            // The pinned sing-box rejects detour to an empty direct outbound at
            // DNS transport startup. Omit detour: NewRemoteDialer uses the
            // default protected direct dialer (auto_detect_interface=true).
            // Remote DNS must retain its explicit proxy detour.
            if(settings.split)servers.put(sserver(settings.domestic,"domestic-dns",null));
            JSONArray rules=new JSONArray();
            for(RoutingSettings.Rule rule:routing.effectiveRules())if(rule.action==RoutingSettings.Action.BLOCK &&
                    (rule.kind==RoutingSettings.Kind.DOMAIN||rule.kind==RoutingSettings.Kind.EXACT))
                rules.put(new JSONObject().put(rule.kind==RoutingSettings.Kind.EXACT?"domain":"domain_suffix",arr(rule.value)).put("action","reject"));
            if(!settings.hosts.isEmpty()) {
                servers.put(new JSONObject().put("type","hosts").put("tag","user-hosts").put("predefined",hosts));
                rules.put(new JSONObject().put("domain",new JSONArray(new ArrayList<>(settings.hosts.keySet())))
                    .put("action","route").put("server","user-hosts"));
            }
            if(settings.split && domains.length()>0)rules.put(new JSONObject().put("domain_suffix",domains).put("action","route")
                .put("server",matched.equals("remote")?"vpn-dns":"domestic-dns"));
            if(settings.fake) {
                servers.put(new JSONObject().put("type","fakeip").put("tag","fake-dns")
                    .put("inet4_range","198.18.0.0/15").put("inet6_range","fc00::/18"));
                rules.put(new JSONObject().put("query_type",new JSONArray().put("A").put("AAAA"))
                    .put("action","route").put("server","fake-dns"));
            }
            JSONObject dns=new JSONObject().put("servers",servers).put("rules",rules)
                .put("final",fallback.equals("remote")?"vpn-dns":"domestic-dns");
            if(settings.strategy!=DnsSettings.Strategy.AUTO)
                dns.put("strategy",settings.strategy==DnsSettings.Strategy.IPV4?"ipv4_only":"ipv6_only");
            root.put("dns",dns);
        }
        return root.toString();
    }
}
