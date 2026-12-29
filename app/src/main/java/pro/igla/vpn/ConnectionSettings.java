package pro.igla.vpn;
import org.json.*;

/** Live TUN settings. Scans and isolated checks retain baseline settings. */
final class ConnectionSettings {
    final int mtu,probeSeconds;
    enum IpMode { DUAL, IPV4, IPV6 }
    final boolean sniff,keepAlive,tfo,mux,fragment,noise,allowUdp,visionUdp443;
    final int keepIdle,keepInterval;
    final IpMode ipMode;
    final String fragmentPackets,fragmentLength,fragmentInterval,noiseLength,noiseDelay;
    final EchOptions.Mode echMode;
    final String echDoh;
    ConnectionSettings(int mtu,int probeSeconds,boolean sniff) {
        this(mtu,probeSeconds,sniff,false,60,15,false,false);
    }
    ConnectionSettings(int mtu,int probeSeconds,boolean sniff,boolean keepAlive,int keepIdle,int keepInterval,boolean tfo,boolean mux) {
        this(mtu,probeSeconds,sniff,keepAlive,keepIdle,keepInterval,tfo,mux,false,false,IpMode.DUAL,true);
    }
    ConnectionSettings(int mtu,int probeSeconds,boolean sniff,boolean keepAlive,int keepIdle,int keepInterval,boolean tfo,boolean mux,boolean fragment,boolean noise,IpMode ipMode,boolean allowUdp) {
        this(mtu,probeSeconds,sniff,keepAlive,keepIdle,keepInterval,tfo,mux,fragment,noise,ipMode,allowUdp,true);
    }
    ConnectionSettings(int mtu,int probeSeconds,boolean sniff,boolean keepAlive,int keepIdle,int keepInterval,boolean tfo,boolean mux,boolean fragment,boolean noise,IpMode ipMode,boolean allowUdp,boolean visionUdp443) {
        this(mtu,probeSeconds,sniff,keepAlive,keepIdle,keepInterval,tfo,mux,fragment,noise,ipMode,allowUdp,visionUdp443,
                DpiOptions.PACKETS,DpiOptions.LENGTH,DpiOptions.INTERVAL,DpiOptions.NOISE_LENGTH,DpiOptions.NOISE_DELAY);
    }
    ConnectionSettings(int mtu,int probeSeconds,boolean sniff,boolean keepAlive,int keepIdle,int keepInterval,boolean tfo,boolean mux,
                       boolean fragment,boolean noise,IpMode ipMode,boolean allowUdp,boolean visionUdp443,
                       String fragmentPackets,String fragmentLength,String fragmentInterval,String noiseLength,String noiseDelay) {
        this(mtu,probeSeconds,sniff,keepAlive,keepIdle,keepInterval,tfo,mux,fragment,noise,ipMode,allowUdp,visionUdp443,fragmentPackets,fragmentLength,fragmentInterval,noiseLength,noiseDelay,EchOptions.Mode.PROFILE,EchOptions.DEFAULT_DOH);
    }
    ConnectionSettings(int mtu,int probeSeconds,boolean sniff,boolean keepAlive,int keepIdle,int keepInterval,boolean tfo,boolean mux,
                       boolean fragment,boolean noise,IpMode ipMode,boolean allowUdp,boolean visionUdp443,
                       String fragmentPackets,String fragmentLength,String fragmentInterval,String noiseLength,String noiseDelay,EchOptions.Mode echMode,String echDoh) {
        this.echMode=java.util.Objects.requireNonNull(echMode);this.echDoh=EchOptions.resolver(echDoh);
        if(mtu<1280||mtu>1500)throw new IllegalArgumentException("MTU: от 1280 до 1500");
        if(probeSeconds<6||probeSeconds>60)throw new IllegalArgumentException("HTTPS-проверка: от 6 до 60 секунд");
        if(keepIdle<5||keepIdle>3600||keepInterval<1||keepInterval>300)throw new IllegalArgumentException("Keep Alive: ожидание 5–3600, интервал 1–300 секунд");
        this.mtu=mtu;this.probeSeconds=probeSeconds;this.sniff=sniff;
        this.keepAlive=keepAlive;this.keepIdle=keepIdle;this.keepInterval=keepInterval;this.tfo=tfo;this.mux=mux;
        this.fragment=fragment;this.noise=noise;this.ipMode=java.util.Objects.requireNonNull(ipMode);this.allowUdp=allowUdp;this.visionUdp443=visionUdp443;
        this.fragmentPackets=DpiOptions.packets(fragmentPackets);
        this.fragmentLength=DpiOptions.range(fragmentLength,1,16384,"Fragment: длина");
        this.fragmentInterval=DpiOptions.range(fragmentInterval,0,1000,"Fragment: интервал");
        this.noiseLength=DpiOptions.range(noiseLength,1,1400,"Noise: размер");
        this.noiseDelay=DpiOptions.range(noiseDelay,0,1000,"Noise: интервал");
        if(noise&&(fragment||keepAlive||tfo||mux))throw new IllegalArgumentException("Noise для UDP-транспорта несовместим с выбранными TCP/Mux/TLS-параметрами");
    }
    ConnectionSettings networkDefaults(){
        ConnectionSettings d=defaults();
        return new ConnectionSettings(d.mtu,d.probeSeconds,d.sniff,keepAlive,keepIdle,keepInterval,tfo,d.mux,
            fragment,noise,d.ipMode,d.allowUdp,d.visionUdp443,fragmentPackets,fragmentLength,fragmentInterval,noiseLength,noiseDelay,echMode,echDoh);
    }
    static ConnectionSettings defaults(){return new ConnectionSettings(XrayConfig.MTU,18,false);}
    static ConnectionSettings liveDefaults(){return new ConnectionSettings(XrayConfig.MTU,18,false,false,60,15,false,false,false,false,IpMode.IPV4,true);}
    String serialize() throws JSONException {
        return new JSONObject().put("version",1).put("mtu",mtu).put("probeSeconds",probeSeconds).put("sniff",sniff)
            .put("keepAlive",keepAlive).put("keepIdle",keepIdle).put("keepInterval",keepInterval).put("tfo",tfo).put("mux",mux)
            .put("fragment",fragment).put("noise",noise).put("ipMode",ipMode.name()).put("allowUdp",allowUdp).put("visionUdp443",visionUdp443)
            .put("fragmentPackets",fragmentPackets).put("fragmentLength",fragmentLength).put("fragmentInterval",fragmentInterval)
            .put("noiseLength",noiseLength).put("noiseDelay",noiseDelay).put("echMode",echMode.name()).put("echDoh",echDoh).toString();
    }
    static ConnectionSettings deserialize(String saved) throws JSONException {
        JSONObject j=new JSONObject(saved);
        if(j.getInt("version")!=1)throw new JSONException("connection settings version");
        return new ConnectionSettings(j.getInt("mtu"),j.getInt("probeSeconds"),j.getBoolean("sniff"),
            j.optBoolean("keepAlive",false),j.optInt("keepIdle",60),j.optInt("keepInterval",15),j.optBoolean("tfo",false),j.optBoolean("mux",false),
            j.optBoolean("fragment",false),j.optBoolean("noise",false),IpMode.valueOf(j.optString("ipMode","DUAL")),j.optBoolean("allowUdp",true),j.optBoolean("visionUdp443",true),
            j.optString("fragmentPackets",DpiOptions.PACKETS),j.optString("fragmentLength",DpiOptions.LENGTH),j.optString("fragmentInterval",DpiOptions.INTERVAL),
            j.optString("noiseLength",DpiOptions.NOISE_LENGTH),j.optString("noiseDelay",DpiOptions.NOISE_DELAY),
            EchOptions.Mode.valueOf(j.optString("echMode","PROFILE")),j.optString("echDoh",EchOptions.DEFAULT_DOH));
    }
    String outboundOptionsSummary() {
        java.util.List<String> enabled=new java.util.ArrayList<>();
        if(keepAlive)enabled.add("TCP Keep Alive ("+keepIdle+"/"+keepInterval+" с)");
        if(tfo)enabled.add("TCP Fast Open");
        if(mux)enabled.add("Mux");
        if(fragment)enabled.add("TLS Fragmentation");
        if(noise)enabled.add("UDP Noise");
        return enabled.isEmpty()?"нет дополнительных опций":String.join(", ",enabled);
    }
    static final int KEEP=1,FAST=2,MULTIPLEX=4,FRAGMENT=8,NOISE=16,ALL_OPTIONAL=31;
    int optionalMask(){return (keepAlive?KEEP:0)|(tfo?FAST:0)|(mux?MULTIPLEX:0)|(fragment?FRAGMENT:0)|(noise?NOISE:0);}
    String transportSignature(){
        return "v1:"+optionalMask()+":"+keepIdle+":"+keepInterval+":"+fragmentPackets+":"+fragmentLength+":"+fragmentInterval+":"+noiseLength+":"+noiseDelay;
    }
    ConnectionSettings withOptionalMask(int mask){
        return new ConnectionSettings(mtu,probeSeconds,sniff,(mask&KEEP)!=0,keepIdle,keepInterval,(mask&FAST)!=0,
            (mask&MULTIPLEX)!=0,(mask&FRAGMENT)!=0,(mask&NOISE)!=0,ipMode,allowUdp,visionUdp443,
            fragmentPackets,fragmentLength,fragmentInterval,noiseLength,noiseDelay,echMode,echDoh);
    }
    static String optionalNames(int mask){
        java.util.List<String> names=new java.util.ArrayList<>();
        if((mask&KEEP)!=0)names.add("TCP Keep Alive");
        if((mask&FAST)!=0)names.add("TCP Fast Open");
        if((mask&MULTIPLEX)!=0)names.add("Mux");
        if((mask&FRAGMENT)!=0)names.add("TLS Fragmentation");
        if((mask&NOISE)!=0)names.add("UDP Noise");
        return String.join(", ",names);
    }
    static final class Adapted {
        final String config;final int omitted;
        Adapted(String config,int omitted){this.config=config;this.omitted=omitted;}
    }
    /** Preview only; caller must authorize each omission for this profile/engine.
     * All imported transport, TLS and routing settings remain unchanged. */
    static Adapted previewCompatible(String base,boolean xray,ConnectionSettings o)throws JSONException,XrayConfig.InvalidProfile{
        try{return new Adapted(compileOutbound(base,xray,o),0);}
        catch(XrayConfig.InvalidProfile strict){
            int requested=o.optionalMask(),omitted=0;
            for(int bit:new int[]{KEEP,FAST,MULTIPLEX,FRAGMENT,NOISE})if((requested&bit)!=0){
                try{compileOutbound(base,xray,o.withOptionalMask(bit));}
                catch(XrayConfig.InvalidProfile unsupported){omitted|=bit;}
            }
            if(omitted==0)throw strict;
            return new Adapted(compileOutbound(base,xray,o.withOptionalMask(requested&~omitted)),omitted);
        }
    }
    /** Apply outbound options before BOTH preflight and real tunnel. Reject unsupported
     * combinations rather than silently connecting without the requested options. */
    static String compileOutbound(String base,boolean xray,ConnectionSettings o) throws JSONException,XrayConfig.InvalidProfile {
        // Xray's ordinary Vision flow rejects UDP/443. Match sing-box's
        // behavior when UDP is allowed, without changing credentials or server.
        // This is a client-side compatibility option, not proof of call success.
        if(xray&&o.allowUdp&&o.visionUdp443)base=CallTransportPolicy.allowVisionUdp443(base);
        base=EchOptions.apply(base,xray,o.echMode,o.echDoh);
        if(!o.keepAlive&&!o.tfo&&!o.mux&&!o.fragment&&!o.noise)return base;
        JSONObject root=new JSONObject(base);
        JSONArray out=root.getJSONArray("outbounds");
        JSONObject proxy=null;
        for(int i=0;i<out.length();i++) {
            JSONObject item=out.getJSONObject(i);
            if("proxy".equals(item.optString("tag"))){proxy=item;break;}
        }
        if(proxy==null)throw new XrayConfig.InvalidProfile("TCP/Mux: нет совместимого исходящего прокси");
        String protocol=proxy.optString(xray?"protocol":"type");
        JSONObject stream=xray?proxy.optJSONObject("streamSettings"):proxy.optJSONObject("transport");
        String network=stream==null?"tcp":stream.optString(xray?"network":"type","tcp");
        if(o.noise) {
            if(!xray||stream==null||!DpiOptions.udp(network))
                throw new XrayConfig.InvalidProfile("UDP Noise: требуется Hysteria2 или mKCP в Xray");
            // Explicit profile parameters take precedence over global defaults.
            if(!DpiOptions.hasMask(stream,"udp","noise"))
                DpiOptions.mask(stream,"udp","noise",DpiOptions.noise(o.noiseLength,o.noiseDelay));
            return root.toString();
        }
        if(!java.util.Arrays.asList("vless","vmess","trojan","shadowsocks","socks","ssh").contains(protocol)
            ||!java.util.Arrays.asList("tcp","raw","ws","websocket","grpc","httpupgrade","http","h2").contains(network))
            throw new XrayConfig.InvalidProfile("Дополнительные опции ("+o.outboundOptionsSummary()+"): выбранный транспорт не поддерживается");
        if(o.fragment) {
            if(xray) {
                if(stream==null||(!"tls".equals(stream.optString("security"))&&!("reality".equals(stream.optString("security"))&&DpiOptions.hasMask(stream,"tcp","fragment")))
                    ||!java.util.Arrays.asList("tcp","raw","ws","grpc","httpupgrade").contains(network))
                    throw new XrayConfig.InvalidProfile("TLS Fragmentation: обычный TLS; REALITY требует индивидуальной маски сервера");
                if(!DpiOptions.hasMask(stream,"tcp","fragment"))
                    DpiOptions.mask(stream,"tcp","fragment",DpiOptions.frag(o.fragmentPackets,o.fragmentLength,o.fragmentInterval));
            } else {
                JSONObject tls=proxy.optJSONObject("tls");
                if(tls==null||!tls.optBoolean("enabled")||tls.has("reality"))
                    throw new XrayConfig.InvalidProfile("TLS Fragmentation: требуется TLS sing-box без REALITY");
                if(tls.optString("server_name","").isEmpty())
                    throw new XrayConfig.InvalidProfile("TLS Fragmentation sing-box: нужен SNI (имя сервера)");
                if(!DpiOptions.PACKETS.equals(o.fragmentPackets)||!DpiOptions.LENGTH.equals(o.fragmentLength)||!DpiOptions.INTERVAL.equals(o.fragmentInterval))
                    throw new XrayConfig.InvalidProfile("Настраиваемые размеры и интервалы фрагментации требуют Xray");
                if(!tls.has("record_fragment"))tls.put("record_fragment",true);
            }
        }
        if(o.mux) {
            if(!"vless".equals(protocol)&&!"vmess".equals(protocol))
                throw new XrayConfig.InvalidProfile("Mux пока только VLESS/VMess без Vision; требуется поддержка сервера");
            JSONObject account=xray?proxy.getJSONObject("settings"):proxy;
            if(!account.optString("flow","").isEmpty())
                throw new XrayConfig.InvalidProfile("Mux несовместим с Vision");
            if(xray)proxy.put("mux",new JSONObject().put("enabled",true).put("concurrency",128)
                .put("xudpConcurrency",-1).put("xudpProxyUDP443","skip"));
            else proxy.put("multiplex",new JSONObject().put("enabled",true).put("protocol","smux").put("max_streams",8));
        }
        if(xray&&(o.keepAlive||o.tfo)) {
            JSONObject socket=stream.optJSONObject("sockopt");
            if(socket==null){socket=new JSONObject();stream.put("sockopt",socket);}
            if(o.keepAlive){if(!socket.has("tcpKeepAliveIdle"))socket.put("tcpKeepAliveIdle",o.keepIdle);if(!socket.has("tcpKeepAliveInterval"))socket.put("tcpKeepAliveInterval",o.keepInterval);}
            if(o.tfo&&!socket.has("tcpFastOpen"))socket.put("tcpFastOpen",true);
        } else if(!xray) {
            if(o.keepAlive){if(!proxy.has("tcp_keep_alive"))proxy.put("tcp_keep_alive",o.keepIdle+"s");if(!proxy.has("tcp_keep_alive_interval"))proxy.put("tcp_keep_alive_interval",o.keepInterval+"s");}
            if(o.tfo&&!proxy.has("tcp_fast_open"))proxy.put("tcp_fast_open",true);
        }
        return root.toString();
    }
    // The HTTP proxy uses the selected DNS IP strategy. Only options
    // applied to the actual TUN interface require creating that interface.
    boolean requiresScanTun(){
        return mtu!=XrayConfig.MTU||sniff||!allowUdp;
    }
    static String compile(String base,boolean xray,ConnectionSettings options) throws JSONException {
        if(options.mtu==XrayConfig.MTU&&!options.sniff&&options.ipMode==IpMode.DUAL&&options.allowUdp)return base;
        JSONObject root=new JSONObject(base);
        JSONArray inbounds=root.getJSONArray("inbounds");
        JSONObject tun=null;
        for(int i=0;i<inbounds.length();i++){
            JSONObject inbound=inbounds.getJSONObject(i);
            if("tun".equals(inbound.optString("tag"))){tun=inbound;break;}
        }
        if(tun==null)throw new IllegalArgumentException("TUN отсутствует в конфигурации");
        if(xray) {
            tun.getJSONObject("settings").put("mtu",options.mtu);
            if(options.sniff&&!tun.has("sniffing"))tun.put("sniffing",new JSONObject().put("enabled",true).put("routeOnly",true)
                .put("destOverride",new JSONArray().put("http").put("tls").put("quic")));
        } else {
            tun.put("mtu",options.mtu);
            if(options.sniff) {
                JSONObject route=root.getJSONObject("route");
                JSONArray previous=route.optJSONArray("rules");
                boolean exists=false;
                if(previous!=null)for(int i=0;i<previous.length();i++){
                    JSONObject rule=previous.getJSONObject(i);
                    if("sniff".equals(rule.optString("action"))&&"tun".equals(rule.optString("inbound")))exists=true;
                }
                if(!exists){
                    JSONArray rules=new JSONArray().put(new JSONObject().put("inbound","tun").put("action","sniff"));
                    if(previous!=null)for(int i=0;i<previous.length();i++)rules.put(previous.get(i));
                    route.put("rules",rules);
                }
            }
        }
        if(options.ipMode!=IpMode.DUAL||!options.allowUdp)applyNetworkPolicy(root,xray,options);
        return root.toString();
    }
    void validateDns(DnsSettings dns) {
        if(ipMode!=IpMode.DUAL && (!dns.enabled||dns.fake||dns.strategy!=(ipMode==IpMode.IPV4?DnsSettings.Strategy.IPV4:DnsSettings.Strategy.IPV6)))
            throw new IllegalArgumentException("Один IP-протокол требует включённого DNS с той же IP-стратегией, без FakeDNS");
    }
    /** Both Android default routes remain installed. Reject in-core rather than
     * dropping a route and potentially sending a disabled family outside VPN. */
    private static void applyNetworkPolicy(JSONObject root,boolean xray,ConnectionSettings o) throws JSONException {
        JSONObject route=root.optJSONObject(xray?"routing":"route");
        if(route==null){route=new JSONObject();root.put(xray?"routing":"route",route);}
        JSONArray previous=route.optJSONArray("rules");
        JSONArray rules=new JSONArray();
        if(xray) {
            JSONArray out=root.getJSONArray("outbounds");
            boolean exists=false;
            for(int i=0;i<out.length();i++)if("network-block".equals(out.getJSONObject(i).optString("tag")))exists=true;
            if(!exists)out.put(new JSONObject().put("tag","network-block").put("protocol","blackhole"));
            // Preserve pre-existing DNS handling before rejecting user traffic.
            // The custom DNS synthetic resolver is IPv4 even in IPv6 mode.
            if(previous!=null)for(int i=0;i<previous.length();i++){
                JSONObject rule=previous.getJSONObject(i);
                if(DnsManager.xrayDnsRoute(rule))rules.put(rule);
            }
            if(o.ipMode!=IpMode.DUAL)rules.put(xBlock().put("ip",new JSONArray().put(o.ipMode==IpMode.IPV4?"::/0":"0.0.0.0/0")));
            if(!o.allowUdp)rules.put(xBlock().put("network","udp").put("port","1-52,54-65535"));
            if(previous!=null)for(int i=0;i<previous.length();i++){
                JSONObject rule=previous.getJSONObject(i);
                if(!(DnsManager.xrayDnsRoute(rule)))rules.put(rule);
            }
        }else{
            // Port 53 stays hijacked by the configured DNS engine, not direct.
            if(previous!=null)for(int i=0;i<previous.length();i++){
                JSONObject rule=previous.getJSONObject(i);
                if("hijack-dns".equals(rule.optString("action"))&&rule.has("port"))rules.put(rule);
            }
            if(o.ipMode!=IpMode.DUAL)rules.put(sBlock().put("ip_version",o.ipMode==IpMode.IPV4?6:4));
            if(!o.allowUdp)rules.put(sBlock().put("network","udp"));
            if(previous!=null)for(int i=0;i<previous.length();i++){
                JSONObject rule=previous.getJSONObject(i);
                if(!("hijack-dns".equals(rule.optString("action"))&&rule.has("port")))rules.put(rule);
            }
        }
        route.put("rules",rules);
    }
    private static JSONObject xBlock() throws JSONException {return new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("tun")).put("outboundTag","network-block");}
    private static JSONObject sBlock() throws JSONException {return new JSONObject().put("inbound","tun").put("action","reject");}
}
