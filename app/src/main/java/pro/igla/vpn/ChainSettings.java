package pro.igla.vpn;

import java.net.URI;
import java.util.*;
import org.json.*;

/** Ordered TCP proxy chain, stored as references into the shared profile pool.
 * Legacy one-hop relay and ByeDPI compilation is retained separately. */
final class ChainSettings {
    static final String ENTRY="chain-entry";
    final boolean enabled;
    final String entryId; // legacy accessor
    final List<String> entryIds;
    ChainSettings(boolean enabled,String entryId){this(enabled,entryId.isEmpty()?Collections.emptyList():Collections.singletonList(entryId));}
    ChainSettings(boolean enabled,List<String> ids){
        if(ids.stream().anyMatch(id->id==null||id.isEmpty())||new HashSet<>(ids).size()!=ids.size())
            throw new IllegalArgumentException("Повторяющиеся или пустые серверы цепочки");
        if(enabled&&ids.isEmpty())throw new IllegalArgumentException("Добавьте сервер в цепочку");
        this.enabled=enabled;entryIds=Collections.unmodifiableList(new ArrayList<>(ids));
        entryId=ids.isEmpty()?"":ids.get(0);
    }
    static ChainSettings defaults(){return new ChainSettings(false,"");}
    String serialize() throws JSONException {
        return new JSONObject().put("version",2).put("enabled",enabled).put("entryIds",new JSONArray(entryIds)).toString();
    }
    static ChainSettings deserialize(String raw) throws JSONException {
        JSONObject j=new JSONObject(raw);int v=j.getInt("version");
        if(v==1)return new ChainSettings(j.getBoolean("enabled"),j.getString("entryId"));
        if(v!=2)throw new JSONException("chain settings version");
        List<String> ids=new ArrayList<>();JSONArray arr=j.getJSONArray("entryIds");
        for(int i=0;i<arr.length();i++)ids.add(arr.getString(i));
        return new ChainSettings(j.getBoolean("enabled"),ids);
    }
    List<Profile> entries(List<Profile> profiles){
        if(!enabled)return Collections.emptyList();
        Map<String,Profile> pool=new HashMap<>();
        for(Profile p:profiles)if(eligibleEntry(p))pool.put(ProfileList.identity(p),p);
        List<Profile> result=new ArrayList<>();
        for(String id:entryIds){Profile p=pool.get(id);if(p==null)return Collections.emptyList();result.add(p);}
        return result;
    }
    Profile entry(List<Profile> profiles){List<Profile> list=entries(profiles);return list.isEmpty()?null:list.get(0);}
    private static boolean ipv4(String host){
        if(host==null||!host.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}"))return false;
        for(String part:host.split("\\."))if(Integer.parseInt(part)>255)return false;
        return true;
    }
    static boolean eligibleEntry(Profile p){
        if(p!=null&&NodeType.of(p)==NodeType.RELAY)return RelayNode.chainSupported(p);
        return p!=null&&Arrays.asList("socks","socks4","socks4a","http","https","vless","vmess","trojan","ss","ssh").contains(p.protocol)&&!udpExit(p);
    }
    static boolean relayFirst(List<Profile> nodes){
        return !nodes.isEmpty()&&NodeType.of(nodes.get(0))==NodeType.RELAY;
    }
    static void validateOrder(List<Profile> nodes){
        for(int i=1;i<nodes.size();i++)if(NodeType.of(nodes.get(i))==NodeType.RELAY)
            throw new IllegalArgumentException("Relay может быть только первым узлом цепочки");
    }
    private static final Set<String> TCP_TYPES=new HashSet<>(Arrays.asList("socks","http","vless","vmess","trojan","shadowsocks","ssh"));
    private static String tag(int index){return index==0?ENTRY:ENTRY+"-"+(index+1);}
    private static String detour(JSONObject node,boolean xray){
        if(!xray)return node.optString("detour");
        JSONObject stream=node.optJSONObject("streamSettings");
        JSONObject sock=stream==null?null:stream.optJSONObject("sockopt");
        return sock==null?"":sock.optString("dialerProxy");
    }
    private static String tcpIssue(JSONObject node,boolean xray){
        String protocol=node.optString(xray?"protocol":"type","не задан");
        if(!TCP_TYPES.contains(protocol))return "неподдерживаемый протокол "+protocol;
        JSONObject settings=xray?node.optJSONObject("settings"):node;
        if(settings==null)return "отсутствуют настройки протокола "+protocol;
        JSONObject stream=xray?node.optJSONObject("streamSettings"):node.optJSONObject("transport");
        String network=stream==null?"tcp":stream.optString(xray?"network":"type","tcp");
        String flow=settings.optString("flow","");
        String details=" (протокол: "+protocol+", транспорт: "+network+", flow: "+(flow.isEmpty()?"нет":flow)+")";
        if(!flow.isEmpty()&&!"xtls-rprx-vision".equals(flow))return "flow не поддерживается в этой реализации цепочки"+details;
        if(!Arrays.asList("tcp","raw","ws","grpc","httpupgrade","xhttp","http","h2").contains(network))
            return "неподдерживаемый транспорт"+details;
        return null;
    }
    private static boolean tcpNode(JSONObject node,boolean xray){return tcpIssue(node,xray)==null;}
    private static String chainIssue(JSONObject node,boolean xray){
        if(!"proxy".equals(node.optString("tag")))return "неожиданный тег исходящего соединения";
        String issue=tcpIssue(node,xray);
        if(issue!=null)return issue;
        if(!detour(node,xray).isEmpty())return "уже задан промежуточный маршрут ("+(xray?"dialerProxy":"detour")+")";
        return null;
    }
    static String relayTargetIssue(String config,boolean xray)throws JSONException{
        return chainIssue(new JSONObject(config).getJSONArray("outbounds").getJSONObject(0),xray);
    }
    private static void link(JSONObject node,String previous,boolean xray)throws JSONException{
        if(xray){
            JSONObject stream=node.optJSONObject("streamSettings");
            if(stream==null){stream=new JSONObject();node.put("streamSettings",stream);}
            JSONObject sock=stream.optJSONObject("sockopt");
            if(sock==null){sock=new JSONObject();stream.put("sockopt",sock);}
            sock.put("dialerProxy",previous);
        }else node.put("detour",previous);
    }
    static String compileChain(String exitConfig,List<String> configs,boolean xray)throws JSONException,XrayConfig.InvalidProfile{
        if(configs.isEmpty())throw new XrayConfig.InvalidProfile("Цепочка: нет входных серверов");
        JSONObject root=new JSONObject(exitConfig);
        JSONArray out=root.getJSONArray("outbounds");
        JSONObject exit=out.getJSONObject(0);
        String exitIssue=chainIssue(exit,xray);
        if(exitIssue!=null)throw new XrayConfig.InvalidProfile("Цепочка: выходной сервер — "+exitIssue);
        for(int i=0;i<configs.size();i++){
            JSONObject upstream=new JSONObject(configs.get(i));
            JSONObject node=upstream.getJSONArray("outbounds").getJSONObject(0);
            String entryIssue=chainIssue(node,xray);
            if(entryIssue!=null)throw new XrayConfig.InvalidProfile("Цепочка: промежуточный сервер №"+(i+1)+" — "+entryIssue);
            if(!xray){
                JSONObject dns=root.optJSONObject("dns"),source=upstream.optJSONObject("dns");
                JSONArray target=dns==null?null:dns.optJSONArray("servers"),servers=source==null?null:source.optJSONArray("servers");
                if(target!=null&&servers!=null)for(int j=0;j<servers.length();j++){
                    JSONObject server=servers.getJSONObject(j);String name=server.optString("tag");
                    if(!Arrays.asList("bootstrap","ech-bootstrap").contains(name))continue;
                    boolean exists=false;for(int k=0;k<target.length();k++)if(name.equals(target.getJSONObject(k).optString("tag")))exists=true;
                    if(!exists)target.put(server);
                }
            }
            node.put("tag",tag(i));
            if(i>0)link(node,tag(i-1),xray);
            out.put(node);
        }
        link(exit,tag(configs.size()-1),xray);
        return root.toString();
    }
    /** Follow only the internally generated, ordered chain tags; no arbitrary routes. */
    static JSONArray verifiedChain(JSONArray out,boolean xray)throws JSONException{
        JSONObject primary=out.getJSONObject(0);
        JSONArray kept=new JSONArray().put(primary);
        String next=detour(primary,xray);
        if(next.isEmpty())return kept;
        Map<String,JSONObject> candidates=new HashMap<>();
        for(int i=1;i<out.length();i++){
            JSONObject node=out.getJSONObject(i);String t=node.optString("tag");
            if(t.equals(ENTRY)||t.matches("chain-entry-[2-9][0-9]*|chain-entry-1[0-9]+")){
                if(candidates.put(t,node)!=null)throw new JSONException("Duplicate chain tag");
            }
        }
        // Retain the original SOCKS5 ByeDPI/relay shape, including Vision.
        if(candidates.size()==1&&candidates.containsKey(ENTRY)&&detour(candidates.get(ENTRY),xray).isEmpty()&&validPair(primary,candidates.get(ENTRY),xray)){
            kept.put(candidates.get(ENTRY));return kept;
        }
        if(!tcpNode(primary,xray)||candidates.isEmpty()||!tag(candidates.size()-1).equals(next))
            throw new JSONException("Invalid proxy chain");
        for(int i=candidates.size()-1;i>=0;i--){
            JSONObject node=candidates.get(tag(i));
            if(node==null||!tcpNode(node,xray)||!next.equals(tag(i)))throw new JSONException("Missing chain entry");
            next=detour(node,xray);
            if(!next.equals(i==0?"":tag(i-1)))throw new JSONException("Invalid chain order");
            kept.put(node);
        }
        return kept;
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



