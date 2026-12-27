package pro.igla.vpn;
import java.net.URI;
import java.net.InetAddress;
import java.util.*;
import org.json.*;

/** DNS addresses are explicit, validated and never silently downgraded. */
final class DnsSettings {
    enum Strategy { AUTO, IPV4, IPV6 }
    enum Source {
        VPN("DNS VPN"), NETWORK("DNS сети (Wi-Fi / оператор)"),
        CLOUDFLARE("Cloudflare"), GOOGLE("Google"), QUAD9("Quad9"), ADGUARD("AdGuard"),
        CUSTOM("Свой DNS"), AUTO("Авто (VPN, иначе сеть)");
        final String label;
        Source(String label){this.label=label;}
        boolean needsNetwork(boolean vpn){return this==NETWORK||this==AUTO&&!vpn;}
        Endpoint endpoint(Endpoint custom){
            switch(this){
                case CLOUDFLARE:return new Endpoint("https://1.1.1.1/dns-query");
                case GOOGLE:return new Endpoint("https://8.8.8.8/dns-query");
                case QUAD9:return new Endpoint("https://9.9.9.9/dns-query");
                case ADGUARD:return new Endpoint("https://dns.adguard-dns.com/dns-query");
                case CUSTOM:return custom;
                default:throw new IllegalStateException("DNS-источник требует активную сеть");
            }
        }
    }
    static final class Endpoint {
        final String type,host,path;
        final int port;
        Endpoint(String text) {
            try {
                URI u=URI.create(text.trim());
                type=u.getScheme().toLowerCase(Locale.ROOT);
                if(!Arrays.asList("https","tls","tcp","udp").contains(type) || u.getHost()==null ||
                    u.getUserInfo()!=null || u.getQuery()!=null || u.getFragment()!=null) throw new IllegalArgumentException();
                host=u.getHost().replace("[","").replace("]","");
                // Literal IP upstreams avoid DNS bootstrap loops and resolver-name leaks.
                String normalized=RoutingSettings.normalize(RoutingSettings.Kind.IP,host);
                if(normalized.isEmpty()) throw new IllegalArgumentException();
                int defaultPort=type.equals("https")?443:type.equals("tls")?853:53;
                port=u.getPort()==-1?defaultPort:u.getPort();
                if(port<1||port>65535) throw new IllegalArgumentException();
                String p=u.getRawPath();
                if(type.equals("https")) path=p==null||p.isEmpty()?"/dns-query":p;
                else {
                    if(p!=null&&!p.isEmpty()) throw new IllegalArgumentException();
                    path="";
                }
            } catch(Exception e) { throw new IllegalArgumentException("DNS: https://1.1.1.1/dns-query, tls://1.1.1.1, tcp://IP:53 или udp://IP:53"); }
        }
        String address() {return type+"://"+(host.contains(":")?"["+host+"]":host)+":"+port+path;}
    }
    static final String DEFAULT_VPN_DNS="https://1.1.1.1/dns-query";
    final boolean enabled,split,fake,vpnCustom;
    final Endpoint remote,domestic,byeDpi;
    // Runtime-only resolver of the physical network; never persisted as a custom DNS.
    private final Endpoint resolvedNetwork;
    final Source directSource,byeDpiSource,vpnSource;
    final Strategy strategy;
    final Map<String,List<String>> hosts;
    DnsSettings(boolean enabled,boolean split,boolean fake,String remote,String domestic,Strategy strategy,String hostText) {
        this(enabled,split,fake,remote,domestic,strategy,hostText,Source.CUSTOM,Source.AUTO,domestic);
    }
    DnsSettings(boolean enabled,boolean split,boolean fake,String remote,String domestic,Strategy strategy,String hostText,
                Source directSource,Source byeDpiSource,String byeDpi){
        this(enabled,split,fake,remote,domestic,strategy,hostText,directSource,byeDpiSource,byeDpi,enabled);
    }
    DnsSettings(boolean enabled,boolean split,boolean fake,String remote,String domestic,Strategy strategy,String hostText,
                Source directSource,Source byeDpiSource,String byeDpi,boolean vpnCustom){
        this(enabled,split,fake,remote,domestic,strategy,hostText,directSource,byeDpiSource,byeDpi,vpnCustom,vpnCustom?Source.CUSTOM:Source.AUTO);
    }
    DnsSettings(boolean enabled,boolean split,boolean fake,String remote,String domestic,Strategy strategy,String hostText,
                Source directSource,Source byeDpiSource,String byeDpi,boolean vpnCustom,Source vpnSource){
        this(enabled,split,fake,remote,domestic,strategy,hostText,directSource,byeDpiSource,byeDpi,vpnCustom,vpnSource,null);
    }
    private DnsSettings(boolean enabled,boolean split,boolean fake,String remote,String domestic,Strategy strategy,String hostText,
                Source directSource,Source byeDpiSource,String byeDpi,boolean vpnCustom,Source vpnSource,Endpoint resolvedNetwork){
        this.resolvedNetwork=resolvedNetwork;
        this.enabled=enabled;this.split=split;this.fake=fake;this.vpnSource=Objects.requireNonNull(vpnSource);this.vpnCustom=this.vpnSource!=Source.AUTO;
        this.remote=new Endpoint(remote);this.domestic=new Endpoint(domestic);this.byeDpi=new Endpoint(byeDpi);
        this.directSource=Objects.requireNonNull(directSource);this.byeDpiSource=Objects.requireNonNull(byeDpiSource);
        this.strategy=Objects.requireNonNull(strategy);
        Map<String,List<String>> map=new LinkedHashMap<>();
        for(String line:RoutingSettings.lines(hostText)) {
            String[] p=line.split("\\s+");
            if(p.length!=2) throw new IllegalArgumentException("Hosts: example.org 192.0.2.1");
            String name=RoutingSettings.normalize(RoutingSettings.Kind.EXACT,p[0]);
            if(p[1].contains("/")) throw new IllegalArgumentException("Hosts: укажите IP без CIDR");
            String ip=RoutingSettings.normalize(RoutingSettings.Kind.IP,p[1]).split("/")[0];
            List<String> ips=map.computeIfAbsent(name,k->new ArrayList<>());
            if(!ips.contains(ip))ips.add(ip);
        }
        if(map.size()>1000) throw new IllegalArgumentException("Не более 1000 доменов Hosts");
        Map<String,List<String>> immutable=new LinkedHashMap<>();
        for(Map.Entry<String,List<String>> e:map.entrySet()) immutable.put(e.getKey(),Collections.unmodifiableList(e.getValue()));
        hosts=Collections.unmodifiableMap(immutable);
        if(split&&fake) throw new IllegalArgumentException("FakeDNS и раздельный DNS пока несовместимы");
    }
    static DnsSettings defaults() { return new DnsSettings(false,false,false,"https://1.1.1.1/dns-query","https://1.0.0.1/dns-query",Strategy.AUTO,"",Source.AUTO,Source.AUTO,"https://1.0.0.1/dns-query",false); }
    static DnsSettings liveDefaults(){return new DnsSettings(true,false,false,DEFAULT_VPN_DNS,"https://1.0.0.1/dns-query",Strategy.IPV4,"",Source.AUTO,Source.AUTO,"https://1.0.0.1/dns-query",false);}
    Endpoint vpnEndpoint(){
        if(vpnSource==Source.NETWORK&&resolvedNetwork!=null)return resolvedNetwork;
        return vpnSource==Source.AUTO||vpnSource==Source.VPN||vpnSource==Source.NETWORK?new Endpoint(DEFAULT_VPN_DNS):vpnSource.endpoint(remote);
    }
    boolean vpnNetworkDirect(){return vpnSource==Source.NETWORK;}
    void requireResolvedNetwork() throws java.io.IOException {
        if(vpnNetworkDirect()&&resolvedNetwork==null)throw new java.io.IOException("DNS текущей сети недоступен");
    }
    DnsSettings resolveVpnNetwork(Endpoint operator) throws java.io.IOException {
        if(!vpnNetworkDirect())return this;
        if(operator==null)throw new java.io.IOException("DNS текущей сети недоступен");
        android.util.Log.i("igLA-DNS","DNS сети напрямую: "+operator.address());
        return new DnsSettings(enabled,split,fake,remote.address(),domestic.address(),strategy,hostText(),
            directSource,byeDpiSource,byeDpi.address(),vpnCustom,vpnSource,operator);
    }
    // Only live sessions activate the DNS policy. Scan/preflight defaults remain unchanged.
    DnsSettings livePolicy(){
        return enabled?this:new DnsSettings(true,split,fake,remote.address(),domestic.address(),strategy,hostText(),
            directSource,byeDpiSource,byeDpi.address(),vpnCustom,vpnSource,resolvedNetwork);
    }
    DnsSettings withSplit(boolean value){
        return new DnsSettings(enabled,value,fake,remote.address(),domestic.address(),strategy,hostText(),
            directSource,byeDpiSource,byeDpi.address(),vpnCustom,vpnSource,resolvedNetwork);
    }
    boolean supports(boolean xray) {return !enabled||!xray||(!vpnEndpoint().type.equals("tls")&&(!split||((directSource!=Source.CUSTOM||!domestic.type.equals("tls"))&&(byeDpiSource!=Source.CUSTOM||!byeDpi.type.equals("tls"))))&&!fake);}
    void validate(RoutingSettings routing) {
        if(routing.domainStrategy!=RoutingSettings.DomainStrategy.AS_IS && (!enabled||fake))
            throw new IllegalArgumentException("Стратегия разрешения требует пользовательский DNS без FakeDNS");
        if(!enabled)return;
        if(split&&routing.hasAppRules())throw new IllegalArgumentException("Раздельный DNS несовместим с правилами приложений");
        if(split&&routing.activeUdpRules().stream().anyMatch(r->r.action!=RoutingSettings.Action.DIRECT))
            throw new IllegalArgumentException("Раздельный DNS несовместим с UDP-исключениями VPN, ByeDPI или Block");
        if(split && routing.mode!=RoutingSettings.Mode.SELECTED && routing.mode!=RoutingSettings.Mode.EXCLUDED && routing.mode!=RoutingSettings.Mode.CUSTOM && !routing.countryPreset())
            throw new IllegalArgumentException("Раздельный DNS: выберите сайты, исключения или пользовательские правила");
        // DNS cannot determine destination IP/port before resolving a name.
        // Do not leak a query via direct DNS when a higher-priority IP/port
        // rule might change its data route. Custom DNS is a domain-only policy.
        if(split)
            for(RoutingSettings.Rule r:routing.effectiveRules())
                if((r.kind==RoutingSettings.Kind.IP||r.kind==RoutingSettings.Kind.GEOIP||r.kind==RoutingSettings.Kind.PORT||r.kind==RoutingSettings.Kind.IP_PORT)&&r.action!=RoutingSettings.Action.DIRECT)
                    throw new IllegalArgumentException("Раздельный DNS: IP/порт не позволяют безопасно определить DNS-маршрут");
        if(fake && (routing.mode!=RoutingSettings.Mode.GLOBAL || routing.blockAds))
            throw new IllegalArgumentException("FakeDNS пока доступен только в глобальном режиме без блокировки");
    }
    String hostText() {
        List<String> lines=new ArrayList<>();
        for(Map.Entry<String,List<String>> e:hosts.entrySet())for(String ip:e.getValue())lines.add(e.getKey()+" "+ip);
        return String.join("\n",lines);
    }
    String serialize() throws JSONException {
        return new JSONObject().put("version",1).put("enabled",enabled).put("split",split).put("fake",fake)
            .put("vpnSource",vpnSource.name()).put("vpnCustom",vpnCustom).put("remote",remote.address()).put("domestic",domestic.address()).put("strategy",strategy.name()).put("hosts",hostText())
            .put("directSource",directSource.name()).put("byeDpiSource",byeDpiSource.name()).put("byeDpi",byeDpi.address()).toString();
    }
    static DnsSettings deserialize(String text) throws JSONException {
        JSONObject j=new JSONObject(text);
        if(j.getInt("version")!=1)throw new JSONException("DNS version");
        return new DnsSettings(j.getBoolean("enabled"),j.getBoolean("split"),j.getBoolean("fake"),
            j.getString("remote"),j.getString("domestic"),Strategy.valueOf(j.getString("strategy")),j.getString("hosts"),
            Source.valueOf(j.optString("directSource","CUSTOM")),Source.valueOf(j.optString("byeDpiSource","AUTO")),j.optString("byeDpi",j.getString("domestic")),j.optBoolean("vpnCustom",j.getBoolean("enabled")&&!new Endpoint(j.getString("remote")).address().equals(new Endpoint(DEFAULT_VPN_DNS).address())), Source.valueOf(j.optString("vpnSource",j.optBoolean("vpnCustom",j.getBoolean("enabled")&&!new Endpoint(j.getString("remote")).address().equals(new Endpoint(DEFAULT_VPN_DNS).address()))?"CUSTOM":"VPN")));
    }
}
