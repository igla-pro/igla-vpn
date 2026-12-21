package pro.igla.vpn;

import java.net.URI;
import java.util.*;
import org.json.*;

/** Two hops with a mandatory SOCKS5 entry and a VLESS/TCP exit.
 * IPv4 literal endpoints avoid an unresolved bootstrap DNS dependency.
 * Never silently downgrade to a single hop. */
final class ChainSettings {
    static final String ENTRY="chain-entry";
    final boolean enabled;
    final String entryId;
    ChainSettings(boolean enabled,String entryId) {
        this.entryId=Objects.requireNonNull(entryId);
        if(enabled&&entryId.isEmpty())throw new IllegalArgumentException("Выберите входной SOCKS5-сервер");
        this.enabled=enabled;
    }
    static ChainSettings defaults(){return new ChainSettings(false,"");}
    String serialize() throws JSONException {
        return new JSONObject().put("version",1).put("enabled",enabled).put("entryId",entryId).toString();
    }
    static ChainSettings deserialize(String raw) throws JSONException {
        JSONObject j=new JSONObject(raw);
        if(j.getInt("version")!=1)throw new JSONException("chain settings version");
        return new ChainSettings(j.getBoolean("enabled"),j.getString("entryId"));
    }
    Profile entry(List<Profile> profiles) {
        if(!enabled)return null;
        for(Profile p:profiles)if(entryId.equals(ProfileList.identity(p))&&eligibleEntry(p))return p;
        return null;
    }
    private static boolean ipv4(String host){
        if(host==null||!host.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}"))return false;
        for(String part:host.split("\\."))if(Integer.parseInt(part)>255)return false;
        return true;
    }
    static boolean eligibleEntry(Profile p){
        if(p==null||!"socks".equals(p.protocol))return false;
        try{return ipv4(URI.create(p.raw).getHost());}catch(IllegalArgumentException e){return false;}
    }
    static String compile(String exitConfig,String entryConfig,boolean xray) throws JSONException,XrayConfig.InvalidProfile {
        return compile(exitConfig,entryConfig,xray,false);
    }
    static String compileByeDpi(String exitConfig,String entryConfig,boolean xray) throws JSONException,XrayConfig.InvalidProfile {
        return compile(exitConfig,entryConfig,xray,true);
    }
    static final class Endpoint {
        final String host,sni;final int port;
        Endpoint(String host,int port,String sni){this.host=host;this.port=port;this.sni=sni;}
    }
    static Endpoint byeDpiEndpoint(String config,boolean xray)throws JSONException{
        JSONObject exit=new JSONObject(config).getJSONArray("outbounds").getJSONObject(0);
        JSONObject settings=xray?exit.getJSONObject("settings"):exit;
        String host=settings.getString(xray?"address":"server");
        int port=settings.getInt(xray?"port":"server_port");
        JSONObject stream=xray?exit.optJSONObject("streamSettings"):exit;
        JSONObject tls=stream==null?null:xray?stream.optJSONObject("realitySettings"):stream.optJSONObject("tls");
        if(tls==null&&xray&&stream!=null)tls=stream.optJSONObject("tlsSettings");
        String name=tls==null?"":tls.optString(xray?"serverName":"server_name","");
        if(name.trim().isEmpty())name=host;
        return new Endpoint(host,port,ByeDpiPresets.normalizeSni(name));
    }
    /**
     * Resolve only the outer VPN server on the captured physical network.
     * Xray's SOCKS detour otherwise sends a domain to the native ByeDPI
     * process, which can resolve it through our own TUN after activation.
     * Keep the original identity for TLS and application-level transports.
     * Never modify the stored subscription/profile.
     */
    static String pinXrayByeDpiEndpoint(String config,android.net.Network network)
            throws JSONException,java.io.IOException {
        JSONObject root=new JSONObject(config);
        JSONObject exit=root.getJSONArray("outbounds").getJSONObject(0);
        JSONObject settings=exit.getJSONObject("settings");
        String host=settings.getString("address");
        if(ipv4(host)||host.indexOf(':')>=0)return config;
        java.net.InetAddress[] addresses=network.getAllByName(host);
        java.net.InetAddress selected=null;
        for(java.net.InetAddress address:addresses){
            if(address.isAnyLocalAddress()||address.isLoopbackAddress()||
                    address.isLinkLocalAddress()||address.isMulticastAddress())continue;
            if(selected==null)selected=address;
            if(address instanceof java.net.Inet4Address){selected=address;break;}
        }
        if(selected==null)throw new java.net.UnknownHostException("ByeDPI: нет адреса VPN-сервера");
        JSONObject stream=exit.getJSONObject("streamSettings");
        String security=stream.optString("security");
        JSONObject tls=stream.optJSONObject("reality".equals(security)?"realitySettings":"tlsSettings");
        if(tls!=null&&tls.optString("serverName","").trim().isEmpty())
            tls.put("serverName",host);
        // Keep implicit HTTP authority independent of the dial address for
        // plaintext transports. TLS transports retain their original SNI.
        for(String key:new String[]{"wsSettings","httpupgradeSettings","xhttpSettings","grpcSettings"}){
            JSONObject options=stream.optJSONObject(key);
            if(options==null)continue;
            String field="grpcSettings".equals(key)?"authority":"host";
            if(options.optString(field,"").trim().isEmpty()&&tls==null)
                options.put(field,host);
        }
        settings.put("address",selected.getHostAddress());
        return root.toString();
    }
    static boolean udpExit(Profile p){
        if(p.isAwg()||Arrays.asList("hy2","hysteria2","hysteria","tuic","wireguard","amneziawg").contains(p.protocol))return true;
        try{String q=URI.create(p.raw).getRawQuery();return q!=null&&q.toLowerCase(Locale.ROOT).matches("(?s).*(?:^|&)(?:type|network|transport)=(?:quic|kcp|mkcp|udp|h3)(?:&|$).*")||q!=null&&q.toLowerCase(Locale.ROOT).matches("(?s).*(?:^|&)alpn=[^&]*h3[^&]*.*");}catch(Exception ignored){return false;}
    }
    /** Structural eligibility, before starting a local proxy. Never guess from the display name. */
    static String byeDpiUnsupported(String exitConfig,boolean xray)throws JSONException{
        JSONArray out=new JSONObject(exitConfig).getJSONArray("outbounds");
        if(out.length()==0)return "UDP-транспорт";
        JSONObject exit=out.getJSONObject(0);
        if(!"proxy".equals(exit.optString("tag"))||!allowedExit(exit,xray,true))
            return "Протокол не поддерживает TCP-цепочку ByeDPI";
        JSONObject stream=xray?exit.optJSONObject("streamSettings"):exit.optJSONObject("transport");
        String transport=stream==null?"tcp":stream.optString(xray?"network":"type","tcp");
        if(!Arrays.asList("tcp","raw","ws","grpc","httpupgrade","xhttp","http","h2").contains(transport))
            return "Транспорт "+transport+" не поддерживает TCP-цепочку ByeDPI";
        JSONObject tls=xray&&stream!=null?stream.optJSONObject("tlsSettings"):exit.optJSONObject("tls");
        JSONArray alpn=tls==null?null:tls.optJSONArray("alpn");
        if(alpn!=null)for(int i=0;i<alpn.length();i++)if(alpn.optString(i).startsWith("h3"))
            return "HTTP/3 использует UDP";
        JSONObject settings=xray?exit.optJSONObject("settings"):exit;
        if(settings==null)throw new JSONException("Missing outbound settings");
        String flow=settings.optString("flow","");
        if(!flow.isEmpty()&&!"xtls-rprx-vision".equals(flow)&&!"xtls-rprx-vision-udp443".equals(flow))
            return "Неподдерживаемый flow";
        JSONObject sock=xray&&stream!=null?stream.optJSONObject("sockopt"):null;
        if((sock!=null&&sock.has("dialerProxy"))||(!xray&&exit.has("detour")))return "Цепочка уже задана";
        return null;
    }
    private static String compile(String exitConfig,String entryConfig,boolean xray,boolean byeDpi) throws JSONException,XrayConfig.InvalidProfile {
        if(byeDpi){
            String unsupported=byeDpiUnsupported(exitConfig,xray);
            if(unsupported!=null)throw new XrayConfig.InvalidProfile("ByeDPI: "+unsupported);
        }
        JSONObject root=new JSONObject(exitConfig), upstream=new JSONObject(entryConfig);
        JSONArray out=root.getJSONArray("outbounds");
        JSONObject exit=out.getJSONObject(0), entry=upstream.getJSONArray("outbounds").getJSONObject(0);
        if(!"proxy".equals(exit.optString("tag"))||!"proxy".equals(entry.optString("tag"))||
            !allowedExit(exit,xray,byeDpi)||!"socks".equals(entry.optString(xray?"protocol":"type")))
            throw new XrayConfig.InvalidProfile("Цепочка: SOCKS5 → VLESS TCP");
        String exitHost,entryHost;
        int exitPort,entryPort;
        if(xray){
            JSONObject es=exit.getJSONObject("settings"),is=entry.getJSONObject("settings");
            exitHost=es.optString("address");entryHost=is.optString("address");
            exitPort=es.optInt("port");entryPort=is.optInt("port");
            JSONObject stream=exit.getJSONObject("streamSettings");
            String network=stream.optString("network","tcp");
            if(!byeDpi&&!"tcp".equals(network)&&!"raw".equals(network))
                throw new XrayConfig.InvalidProfile("Цепочка: выходной транспорт должен быть TCP");
            if(!byeDpi&&!es.optString("flow","").isEmpty())
                throw new XrayConfig.InvalidProfile("Цепочка: Vision пока не поддерживается");
            JSONObject sock=stream.optJSONObject("sockopt");
            if(sock==null){sock=new JSONObject();stream.put("sockopt",sock);}
            if(sock.has("dialerProxy"))throw new XrayConfig.InvalidProfile("Цепочка уже задана");
            sock.put("dialerProxy",ENTRY);
        }else{
            exitHost=exit.optString("server");entryHost=entry.optString("server");
            exitPort=exit.optInt("server_port");entryPort=entry.optInt("server_port");
            if((!byeDpi&&(exit.has("transport")||!exit.optString("flow","").isEmpty()))||exit.has("detour"))
                throw new XrayConfig.InvalidProfile("Цепочка: выход VLESS TCP без Vision");
            exit.put("detour",ENTRY);
        }
        if((!ipv4(exitHost)&&(!byeDpi||exitHost.isEmpty()))||!ipv4(entryHost)||exitPort<=0||entryPort<=0||
            (exitHost.equals(entryHost)&&exitPort==entryPort))
            throw new XrayConfig.InvalidProfile("Цепочка требует два разных IPv4-адреса/порта");
        entry.put("tag",ENTRY);
        out.put(entry);
        return root.toString();
    }
    private static boolean allowedExit(JSONObject exit,boolean xray,boolean byeDpi){
        String protocol=exit.optString(xray?"protocol":"type");
        return "vless".equals(protocol)||(byeDpi&&Arrays.asList("trojan","vmess","shadowsocks").contains(protocol));
    }
    static boolean validPair(JSONObject exit,JSONObject entry,boolean xray){
        if(!"proxy".equals(exit.optString("tag"))||!ENTRY.equals(entry.optString("tag"))||
            !allowedExit(exit,xray,true)||!"socks".equals(entry.optString(xray?"protocol":"type")))return false;
        if(!xray)return ENTRY.equals(exit.optString("detour"));
        JSONObject stream=exit.optJSONObject("streamSettings");
        JSONObject sock=stream==null?null:stream.optJSONObject("sockopt");
        return sock!=null&&ENTRY.equals(sock.optString("dialerProxy"));
    }
}


