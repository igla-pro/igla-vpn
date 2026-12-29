package pro.igla.vpn;

import org.json.*;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Structured share links only; no arbitrary routes, listeners, file paths or direct fallback. */
final class SingBoxConfig {
    static final Set<String> PROTOCOLS=Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
        "ss","vless","vmess","trojan","hysteria2","hy2","tuic","socks","socks4","socks4a","http","https","wireguard","ssh")));
    private static final Set<String> OUTBOUNDS=new HashSet<>(Arrays.asList(
        "shadowsocks","vless","vmess","trojan","hysteria2","tuic","socks","http","ssh"));
    private SingBoxConfig() {}
    static boolean isProxyType(String type) { return OUTBOUNDS.contains(type); }
    static String create(Profile p) throws XrayConfig.InvalidProfile {
        try {
            URI uri=URI.create(p.raw);
            Map<String,String> q=query(uri);
            String kind=p.protocol.equals("hy2")?"hysteria2":p.protocol;
            String socksVersion="socks4".equals(kind)?"4":"socks4a".equals(kind)?"4a":"5";
            boolean httpsProxy="https".equals(kind);
            if(kind.startsWith("socks"))kind="socks";
            if(httpsProxy)kind="http";
            String host=uri.getHost(),auth=uri.getUserInfo();
            int port=uri.getPort();
            JSONObject vm=null;
            if(kind.equals("vmess")) {
                vm=new JSONObject(b64(uri.getSchemeSpecificPart().substring(2).split("\\?",2)[0]));
                host=vm.getString("add"); port=vm.getInt("port"); auth=vm.getString("id");
                for(String k:new String[]{"host","path","sni","alpn","fp","serviceName","authority","mode","ech","fm","fragmentPackets","fragmentLength","fragmentInterval","fragmentMaxSplit","tlsFragment","tlsRecordFragment","tlsFragmentFallbackDelay","socketTcpFastOpen","socketTcpMptcp","socketKeepAliveIdle","socketKeepAliveInterval","noiseLength","noiseDelay"})
                    if(!vm.optString(k).isEmpty()) q.put(k,vm.getString(k));
                ParameterCompatibility.importNativeVmess(vm,q,false);
                q.put("type",vm.optString("net","tcp"));
                q.put("headerType",vm.optString("type","none"));
                if(!vm.optString("tls").isEmpty()) q.put("security",vm.getString("tls"));
            }
            if(kind.equals("ss") && auth==null) {
                String decoded=b64(uri.getSchemeSpecificPart().substring(2).split("\\?",2)[0]);
                int at=decoded.lastIndexOf('@');
                require(at>0,"SS: отсутствует адрес");
                auth=decoded.substring(0,at);
                URI endpoint=URI.create("ss://"+decoded.substring(at+1));
                host=endpoint.getHost(); port=endpoint.getPort();
            }
            host=required(host).replace("[","").replace("]","");
            require(port>0&&port<=65535,"Некорректный порт");
            TransportCompatibility.common(q);
            TransportCompatibility.quic(q,kind);
            CapabilityRegistry.rejectPresent(q,"extra","seed","fm","pqv","fragmentPackets","fragmentLength","fragmentInterval","fragmentMaxSplit","noiseLength","noiseDelay");
            JSONObject out=new JSONObject().put("type",kind.equals("ss")?"shadowsocks":kind)
                .put("tag","proxy").put("server",host).put("server_port",port);
            boolean domain=!host.matches("[0-9]+(?:\\.[0-9]+){3}")&&!host.contains(":");
            if(domain) out.put("domain_resolver","bootstrap");
            String network=q.getOrDefault("type","tcp").toLowerCase(Locale.ROOT);
            CdnTransport.apply(q,q.getOrDefault("security","trojan".equals(kind)?"tls":"none"),network,false);
            if(hasTlsFragment(q))require(Arrays.asList("vless","vmess","trojan").contains(kind)
                &&Arrays.asList("tcp","raw","ws","websocket","grpc","http","h2","httpupgrade").contains(network),
                "TLS fragment: требуется TLS поверх TCP");
            switch(kind) {
                case "ss": {
                    String[] pair=pair(required(auth).contains(":")?auth:b64(auth));
                    out.put("method",required(pair[0])).put("password",required(pair[1]));
                    require(!q.containsKey("plugin")&&!q.containsKey("plugin-opts"),"SS plugin не поддерживается");
                    requirePlain(q,network);
                    break;
                }
                case "socks": {
                    requirePlain(q,network);
                    out.put("version",socksVersion);
                    if(auth!=null&&!auth.isEmpty()) {
                        if(!"5".equals(socksVersion)){
                            require(!auth.contains(":"),"SOCKS4: только user ID");
                            out.put("username",auth);
                        }else{
                            String[] pair=pair(auth);out.put("username",pair[0]).put("password",pair[1]);
                        }
                    }
                    break;
                }
                case "http": {
                    requirePlain(q,network);
                    if(auth!=null&&!auth.isEmpty()){
                        String[] pair=pair(auth);out.put("username",pair[0]).put("password",pair[1]);
                    }
                    if(httpsProxy)tls(out,q,true);
                    break;
                }
                case "vless":
                    require("none".equals(q.getOrDefault("encryption","none")),"VLESS encryption не поддерживается");
                    out.put("uuid",uuid(auth));
                    if(q.containsKey("packetEncoding")) out.put("packet_encoding",q.get("packetEncoding"));
                    if(q.containsKey("flow")) {
                        require("xtls-rprx-vision".equals(q.get("flow"))||"xtls-rprx-vision-udp443".equals(q.get("flow")),"VLESS flow не поддерживается");
                        require(network.equals("tcp")||network.equals("raw"),"Vision требует TCP");
                        out.put("flow","xtls-rprx-vision");
                    }
                    transport(out,q,network); tls(out,q,false);
                    break;
                case "vmess":
                    out.put("uuid",uuid(auth)).put("security",vm.optString("scy","auto"))
                        .put("alter_id",vm.optInt("aid",0));
                    transport(out,q,network); tls(out,q,false);
                    break;
                case "trojan":
                    out.put("password",required(auth));
                    transport(out,q,network); tls(out,q,true);
                    break;
                case "hysteria2":
                    TransportCompatibility.requireQuicTls(q);
                    out.put("password",required(auth));
                    if(q.containsKey("obfs")&&!"none".equals(q.get("obfs"))) {
                        require("salamander".equals(q.get("obfs")),"Hysteria2 obfs не поддерживается");
                        out.put("obfs",new JSONObject().put("type","salamander").put("password",required(q.get("obfs-password"))));
                    }
                    if(q.containsKey("mport")) {
                        JSONArray ports=new JSONArray();
                        for(String range:q.get("mport").split(",")) {
                            String normalized=range.trim().replace('-',':');
                            if(normalized.matches("[0-9]+"))normalized=normalized+":"+normalized;
                            require(normalized.matches("[0-9]+:[0-9]+"),"Некорректный диапазон портов");
                            String[] bounds=normalized.split(":");
                            int lo=Integer.parseInt(bounds[0]),hi=Integer.parseInt(bounds[1]);
                            require(lo>=1&&hi<=65535&&lo<=hi,"Некорректный диапазон портов");
                            ports.put(normalized);
                        }
                        out.remove("server_port"); out.put("server_ports",ports);
                        if(q.containsKey("hopInterval")) out.put("hop_interval",q.get("hopInterval"));
                    }
                    if(q.containsKey("upmbps")) out.put("up_mbps",Integer.parseInt(q.get("upmbps")));
                    if(q.containsKey("downmbps")) out.put("down_mbps",Integer.parseInt(q.get("downmbps")));
                    tls(out,q,true);
                    break;
                case "tuic": {
                    TransportCompatibility.requireQuicTls(q);
                    String[] pair=pair(required(auth));
                    out.put("uuid",uuid(pair[0])).put("password",required(pair[1]));
                    if(q.containsKey("congestion_control")) out.put("congestion_control",q.get("congestion_control"));
                    if(q.containsKey("udp_relay_mode")) out.put("udp_relay_mode",q.get("udp_relay_mode"));
                    tls(out,q,true);
                    break;
                }
                case "ssh": {
                    requirePlain(q,network);
                    String[] pair=pair(required(auth));
                    out.put("user",required(pair[0])).put("password",required(pair[1]))
                        .put("host_key",new JSONArray().put(required(q.get("host_key"))));
                    break;
                }
                case "wireguard": {
                    requirePlain(q,network);
                    JSONObject peer=new JSONObject().put("address",host).put("port",port)
                        .put("public_key",required(q.get("publickey")))
                        .put("allowed_ips",csv(q.getOrDefault("allowedips","0.0.0.0/0,::/0")));
                    if(q.containsKey("presharedkey")) peer.put("pre_shared_key",q.get("presharedkey"));
                    if(q.containsKey("reserved")) {
                        JSONArray reserved=new JSONArray();
                        for(String n:q.get("reserved").split(",")) {
                            int v=Integer.parseInt(n); require(v>=0&&v<=255,"Некорректный reserved"); reserved.put(v);
                        }
                        require(reserved.length()==3,"WireGuard reserved: три байта"); peer.put("reserved",reserved);
                    }
                    out=new JSONObject().put("type","wireguard").put("tag","proxy").put("system",false)
                        .put("address",csv(required(q.get("address")))).put("private_key",required(auth))
                        .put("mtu",Integer.parseInt(q.getOrDefault("mtu","1420"))).put("peers",new JSONArray().put(peer));
                    if(domain) out.put("domain_resolver","bootstrap");
                    break;
                }
                default: throw new XrayConfig.InvalidProfile("sing-box: протокол не поддерживается");
            }
            SocketOptions.apply(out,q,kind,network,false);
            JSONArray dns=new JSONArray().put(new JSONObject().put("type","https").put("tag","vpn-dns")
                .put("server","1.1.1.1").put("detour","proxy"));
            // Bootstrap only for resolving the actual VPN endpoint. User DNS stays routed.
            if(domain) dns.put(new JSONObject().put("type","https").put("tag","bootstrap").put("server","1.1.1.1"));
            JSONObject root=new JSONObject().put("log",new JSONObject().put("level","warn").put("timestamp",false))
                .put("inbounds",new JSONArray().put(SingBoxTunConfig.inbound()))
                .put("dns",new JSONObject().put("servers",dns).put("final","vpn-dns"))
                .put("route",new JSONObject().put("auto_detect_interface",true).put("final","proxy")
                    .put("rules",new JSONArray().put(new JSONObject().put("inbound","tun").put("port",53).put("action","hijack-dns"))));
            if(q.containsKey("spx"))q.put("singbox.tls.reality.spider_x",q.get("spx"));
            ParameterCompatibility.apply(out,q,false);
            if(kind.equals("wireguard")) root.put("endpoints",new JSONArray().put(out)).put("outbounds",new JSONArray());
            else root.put("outbounds",new JSONArray().put(out));
            if(EchOptions.automatic(q.get("ech")) && out.has("tls")) EchOptions.singBootstrap(root,out,EchOptions.DEFAULT_DOH);
            return root.toString();
        } catch(JSONException|IllegalArgumentException e) {
            throw new XrayConfig.InvalidProfile("sing-box · некорректный формат "+p.protocol);
        }
    }
    private static void require(boolean ok,String message) throws XrayConfig.InvalidProfile {
        if(!ok) throw new XrayConfig.InvalidProfile(message);
    }
    private static String required(String value) throws XrayConfig.InvalidProfile {
        require(value!=null&&!value.isEmpty(),"sing-box · отсутствует обязательный параметр"); return value;
    }
    private static String uuid(String value) throws XrayConfig.InvalidProfile {
        return UUID.fromString(required(value)).toString();
    }
    private static String b64(String value) {
        return new String(Base64.getDecoder().decode(value.replace('-','+').replace('_','/')),StandardCharsets.UTF_8);
    }
    private static String[] pair(String value) throws XrayConfig.InvalidProfile {
        String[] pair=value.split(":",2); require(pair.length==2,"Некорректная авторизация"); return pair;
    }
    private static String decode(String value) {
        try { return URLDecoder.decode(value.replace("+","%2B"),"UTF-8"); }
        catch(java.io.UnsupportedEncodingException impossible) { throw new AssertionError(impossible); }
    }
    private static Map<String,String> query(URI uri) {
        Map<String,String> result=new HashMap<>();
        if(uri.getRawQuery()!=null) for(String field:uri.getRawQuery().split("&")) {
            String[] p=field.split("=",2);
            if(p.length==2 && !p[1].isEmpty()){
                String key=decode(p[0]);
                result.put(key,"alpn".equals(key)?DpiOptions.decodeQueryValue(key,p[1]):decode(p[1]));
            }
        }
        return result;
    }
    private static JSONArray csv(String value) {
        JSONArray out=new JSONArray(); for(String s:value.split(",")) if(!s.trim().isEmpty()) out.put(s.trim()); return out;
    }
    private static void requirePlain(Map<String,String> q,String network) throws XrayConfig.InvalidProfile {
        require((network.equals("tcp")||network.equals("raw"))&&"none".equals(q.getOrDefault("security","none"))
            &&"none".equals(q.getOrDefault("headerType","none"))&&!q.containsKey("ech"),"Дополнительный транспорт не поддерживается");
    }
    private static void transport(JSONObject out,Map<String,String> q,String type) throws JSONException,XrayConfig.InvalidProfile {
        if(type.equals("tcp")||type.equals("raw")) {
            require("none".equals(q.getOrDefault("headerType","none")),"TCP HTTP header не поддерживается sing-box");
            return;
        }
        if(type.equals("websocket")) type="ws";
        if(type.equals("h2")) type="http";
        JSONObject t=new JSONObject().put("type",type);
        String path=q.getOrDefault("path","/"), host=q.get("host");
        switch(type) {
            case "ws":
                java.util.regex.Matcher early=java.util.regex.Pattern.compile("([?&])ed=([0-9]+)(?=&|$)").matcher(path);
                if(early.find()){
                    int size=Integer.parseInt(early.group(2));
                    require(!q.containsKey("ed")||Integer.parseInt(q.get("ed"))==size,"WebSocket Early Data conflict");
                    t.put("max_early_data",size);
                    t.put("early_data_header_name","Sec-WebSocket-Protocol");
                    String tail=path.substring(early.end());
                    path=path.substring(0,early.start())+(early.group(1).equals("?")&&tail.startsWith("&")?"?"+tail.substring(1):tail);
                }
                t.put("path",path);
                if(host!=null&&!host.isEmpty()) t.put("headers",new JSONObject().put("Host",host));
                if(q.containsKey("ed")) t.put("max_early_data",Integer.parseInt(q.get("ed")));
                if(q.containsKey("eh")) t.put("early_data_header_name",q.get("eh"));
                break;
            case "httpupgrade":
                t.put("path",path); if(host!=null) t.put("host",host); break;
            case "http":
                t.put("path",path); if(host!=null) t.put("host",csv(host)); break;
            case "grpc":
                require(!"multi".equals(q.get("mode")),"gRPC multiMode не поддерживается");
                require(!q.containsKey("authority"),"gRPC authority не поддерживается");
                t.put("service_name",q.getOrDefault("serviceName",q.getOrDefault("path","")));
                break;
            default: throw new XrayConfig.InvalidProfile("sing-box · транспорт "+(type.equals("xhttp")?"XHTTP":"не поддерживается"));
        }
        out.put("transport",t);
    }
    private static boolean hasTlsFragment(Map<String,String> q){return q.containsKey("tlsFragment")||q.containsKey("tlsRecordFragment")||q.containsKey("tlsFragmentFallbackDelay");}
    private static boolean fragmentBoolean(String value) throws XrayConfig.InvalidProfile {
        require("true".equalsIgnoreCase(value)||"false".equalsIgnoreCase(value)||"1".equals(value)||"0".equals(value),"TLS fragment: true/false");
        return "true".equalsIgnoreCase(value)||"1".equals(value);
    }
    private static void tls(JSONObject out,Map<String,String> q,boolean defaultTls) throws JSONException,XrayConfig.InvalidProfile {
        String security=q.getOrDefault("security",defaultTls?"tls":"none").toLowerCase(Locale.ROOT);
        TransportCompatibility.checkSecurityFields(q,security,false);
        require(!q.containsKey("ech")||security.equals("tls"),"ECH требует TLS");
        require(!hasTlsFragment(q)||security.equals("tls"),"TLS fragment: требуется TLS");
        if(security.equals("none")||security.isEmpty()) {
            require(!defaultTls,"Протокол требует TLS"); return;
        }
        require(security.equals("tls")||security.equals("reality"),"Режим TLS не поддерживается");
        require(!q.containsKey("pcs")&&!q.containsKey("pinSHA256")&&!q.containsKey("vcn")&&!q.containsKey("pin"),"TLS pinning требует отдельной поддержки");
        require(!"1".equals(q.get("insecure"))&&!"true".equalsIgnoreCase(q.get("insecure"))
            &&!"1".equals(q.get("allowInsecure"))&&!"true".equalsIgnoreCase(q.get("allowInsecure")),"Проверка TLS обязательна");
        JSONObject tls=new JSONObject().put("enabled",true).put("insecure",false);
        if(q.containsKey("tlsFragment"))tls.put("fragment",fragmentBoolean(q.get("tlsFragment")));
        if(q.containsKey("tlsRecordFragment"))tls.put("record_fragment",fragmentBoolean(q.get("tlsRecordFragment")));
        if(q.containsKey("tlsFragmentFallbackDelay")){
            String delay=q.get("tlsFragmentFallbackDelay");
            require(tls.optBoolean("fragment"),"TLS fragment fallback delay: включите tlsFragment");
            require(delay.matches("[0-9]{1,4}ms")&&Integer.parseInt(delay.substring(0,delay.length()-2))<=5000,"TLS fragment fallback delay: 0–5000ms");
            tls.put("fragment_fallback_delay",delay);
        }
        String name=q.getOrDefault("sni",q.get("host"));
        if(name!=null&&!name.isEmpty()) tls.put("server_name",name);
        if(q.containsKey("alpn")) tls.put("alpn",csv(q.get("alpn")));
        String fp=q.get("fp");
        if(security.equals("reality")) {
            tls.put("reality",new JSONObject().put("enabled",true).put("public_key",required(q.get("pbk")))
                .put("short_id",q.getOrDefault("sid","")));
            if(fp==null||fp.isEmpty()) fp="chrome";
        }
        if("unsafe".equalsIgnoreCase(fp)) {
            require(!security.equals("reality"),"REALITY требует uTLS");
            tls.put("utls",new JSONObject().put("enabled",false));
        } else if(fp!=null&&!fp.isEmpty()&&!"none".equals(fp))
            tls.put("utls",new JSONObject().put("enabled",true).put("fingerprint",fp));
        if(q.containsKey("ech"))tls.put("ech",EchOptions.singValue(q.get("ech")));
        out.put("tls",tls);
    }
}
