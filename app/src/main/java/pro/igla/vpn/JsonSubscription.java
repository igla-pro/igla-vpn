package pro.igla.vpn;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;

/** Converts recognised JSON subscription entries to the same immutable URI
 * profiles as text imports. Never runs provider-supplied core configuration,
 * inbounds, DNS, routing rules, selectors or chained outbounds. */
final class JsonSubscription {
    private final List<Profile> profiles=new ArrayList<>();
    private final SubscriptionMetadata.Builder meta;
    private JsonSubscription(SubscriptionMetadata.Builder meta){this.meta=meta;}
    static boolean looksLike(String s){return s.startsWith("{")||s.startsWith("[");}
    static List<Profile> decode(String body,SubscriptionMetadata.Builder meta){
        if(body.getBytes(StandardCharsets.UTF_8).length>Subscription.LIMIT)throw new IllegalArgumentException("Subscription too large");
        checkDepth(body);
        try{
            JSONTokener t=new JSONTokener(body);
            Object root=t.nextValue();
            if(!(root instanceof JSONObject)&&!(root instanceof JSONArray)||t.nextClean()!=0)
                throw new IllegalArgumentException("Invalid JSON subscription");
            JsonSubscription parser=new JsonSubscription(meta);
            if(root instanceof JSONObject){
                JSONObject o=(JSONObject)root;
                if(o.has("profiles")||o.has("configs")||o.has("servers")||o.has("proxies")||o.has("links")||o.has("data")){
                    Object routing=o.opt("routing");
                    if(routing instanceof String||routing instanceof JSONObject&&(((JSONObject)routing).has("GlobalProxy")||((JSONObject)routing).has("RemoteDNSType")||((JSONObject)routing).has("ProxySites")))meta.routingJson(routing);
                    if(o.has("routing-enable"))meta.comment("# routing-enable: "+o.optString("routing-enable"));
                    String title=first(o,"title","name");
                    if(!title.isEmpty()&&title.length()<=200&&!title.contains("\n")&&!title.contains("\r"))
                        meta.comment("# profile-title: "+title);
                }
            }
            parser.walk(root,"",0);
            if(parser.profiles.isEmpty())throw new IllegalArgumentException("No supported JSON profiles");
            return parser.profiles;
        }catch(JSONException bad){throw new IllegalArgumentException("Invalid JSON subscription");}
    }
    private static void checkDepth(String text){
        int depth=0;boolean quote=false,escape=false;
        for(int i=0;i<text.length();i++){
            char c=text.charAt(i);
            if(quote){if(escape)escape=false;else if(c=='\\')escape=true;else if(c=='"')quote=false;continue;}
            if(c=='"')quote=true;
            else if(c=='{'||c=='['){if(++depth>48)throw new IllegalArgumentException("Invalid JSON subscription");}
            else if(c=='}'||c==']'){if(--depth<0)throw new IllegalArgumentException("Invalid JSON subscription");}
        }
        if(depth!=0||quote)throw new IllegalArgumentException("Invalid JSON subscription");
    }
    private static final class TooManyProfiles extends IllegalStateException{TooManyProfiles(){super("Too many profiles");}}
    private void add(Profile p){
        if(p.raw.matches("(?is)^vless://00000000-0000-0000-0000-000000000000@0\\.0\\.0\\.0:1(?:[?#].*)?$")){meta.ignored++;return;}
        if(profiles.size()>=20000)throw new TooManyProfiles();
        profiles.add(p);
    }
    private void walk(Object value,String inherited,int depth){
        if(depth>24){meta.ignored++;return;}
        if(value instanceof JSONArray){
            JSONArray a=(JSONArray)value;
            for(int i=0;i<a.length();i++)walk(a.opt(i),inherited,depth+1);
            return;
        }
        if(value instanceof String){try{add(Profile.parse((String)value));}catch(IllegalArgumentException invalid){meta.ignored++;}return;}
        if(!(value instanceof JSONObject)){meta.ignored++;return;}
        JSONObject o=(JSONObject)value;
        String name=first(o,"remarks","name","ps","title"),tag=first(o,"tag");
        if(name.isEmpty())name=inherited.isEmpty()?tag:(!tag.isEmpty()&&!Arrays.asList("proxy","out","main").contains(tag)?inherited+" · "+tag:inherited);
        if(o.has("outbounds")||o.has("endpoints")){
            for(String k:new String[]{"outbounds","endpoints"})if(o.has(k))walk(o.opt(k),name,depth+1);
            return;
        }
        for(String k:new String[]{"raw","uri","link","url"}){
            Object link=o.opt(k);
            if(link instanceof String&&((String)link).contains("://")){
                try{add(Profile.parse((String)link));return;}catch(IllegalArgumentException ignored){}
            }
        }
        try{
            if(o.has("protocol")&&o.has("settings")){xray(o,name);return;}
            if(o.has("add")&&o.has("id")&&o.has("port")){
                add(vmessObject(o,name));return;
            }
            if(o.has("type")&&(o.has("server")||o.has("peers"))){singOrClash(o,name);return;}
        }catch(JSONException|IllegalArgumentException invalid){meta.ignored++;return;}
        boolean container=false;
        for(String k:new String[]{"profiles","configs","servers","proxies","links","data","subscriptions","items","nodes"}){
            Object nested=o.opt(k);
            if(nested instanceof JSONArray||nested instanceof JSONObject){walk(nested,name,depth+1);container=true;}
        }
        if(!container)meta.ignored++;
    }
    private static String first(JSONObject o,String... keys){
        for(String k:keys){Object v=o.opt(k);if(v instanceof String&&!((String)v).isEmpty())return (String)v;if(v instanceof Number)return String.valueOf(v);}
        return "";
    }
    private static String req(String s){if(s==null||s.isEmpty())throw new IllegalArgumentException();return s;}
    private static int port(JSONObject o,String... keys){int p=Integer.parseInt(req(first(o,keys)));if(p<1||p>65535)throw new IllegalArgumentException();return p;}
    private static String enc(String s){
        try{return URLEncoder.encode(s,"UTF-8").replace("+","%20");}catch(java.io.UnsupportedEncodingException e){throw new AssertionError(e);}
    }
    private static String host(String s){
        s=req(s).trim();if(s.startsWith("[")&&s.endsWith("]"))s=s.substring(1,s.length()-1);
        if(s.contains(":")){URI u=URI.create("https://["+s+"]:443");if(u.getHost()==null)throw new IllegalArgumentException();return "["+s+"]";}
        if(!s.matches("[A-Za-z0-9.-]+")||s.startsWith(".")||s.endsWith("."))throw new IllegalArgumentException();return s;
    }
    private static String csv(Object v){
        if(v==null||v==JSONObject.NULL)return "";
        if(v instanceof String||v instanceof Number)return v.toString();
        if(!(v instanceof JSONArray))throw new IllegalArgumentException();
        List<String> values=new ArrayList<>();JSONArray a=(JSONArray)v;
        for(int i=0;i<a.length();i++){Object x=a.opt(i);if(!(x instanceof String)&&!(x instanceof Number))throw new IllegalArgumentException();values.add(x.toString());}
        return String.join(",",values);
    }
    private static void put(Map<String,String> q,String key,String value){if(value!=null&&!value.isEmpty())q.put(key,value);}
    private static void copy(Map<String,String> q,JSONObject o,String dest,String... keys){put(q,dest,first(o,keys));}
    private static void list(Map<String,String> q,JSONObject o,String dest,String key){if(o.has(key))put(q,dest,csv(o.opt(key)));}
    private static JSONObject obj(JSONObject o,String key){JSONObject n=o.optJSONObject(key);return n==null?new JSONObject():n;}
    private static boolean on(JSONObject o,String key){Object v=o.opt(key);return Boolean.TRUE.equals(v)||"true".equalsIgnoreCase(String.valueOf(v))||"1".equals(String.valueOf(v));}
    private static boolean present(JSONObject o,String key){Object v=o.opt(key);return v!=null&&v!=JSONObject.NULL&&!(v instanceof String&&((String)v).isEmpty());}
    private static void reject(JSONObject o,String... keys){for(String k:keys)if(present(o,k))throw new IllegalArgumentException();}
    private static String query(Map<String,String> q){
        List<String> parts=new ArrayList<>();for(Map.Entry<String,String> e:new TreeMap<>(q).entrySet())parts.add(enc(e.getKey())+"="+enc(e.getValue()));
        return parts.isEmpty()?"":"?"+String.join("&",parts);
    }
    private static String label(String name){return name.isEmpty()?"":"#"+enc(name.length()>256?name.substring(0,256):name);}
    private static Profile uri(String scheme,String auth,String server,int port,String name,Map<String,String> q){
        return Profile.parse(scheme+"://"+(auth.isEmpty()?"":auth+"@")+host(server)+":"+port+query(q)+label(name));
    }
    private static Profile vmessObject(JSONObject o,String name)throws JSONException{
        JSONObject vm=new JSONObject(o.toString());String address=req(first(vm,"add"));host(address);port(vm,"port");UUID.fromString(req(first(vm,"id")));
        if(!name.isEmpty())vm.put("ps",name);
        String encoded=Base64.getEncoder().encodeToString(vm.toString().getBytes(StandardCharsets.UTF_8));
        return Profile.parse("vmess://"+encoded);
    }
    private static Profile vmess(String server,int port,JSONObject user,String name,Map<String,String> q)throws JSONException{
        host(server);String id=UUID.fromString(req(first(user,"id","uuid"))).toString();
        JSONObject vm=new JSONObject().put("v","2").put("ps",name).put("add",server.replace("[","").replace("]","")).put("port",port)
            .put("id",id).put("aid",user.optInt("alterId",user.optInt("alter_id",0)))
            .put("scy",first(user,"security","cipher").isEmpty()?"auto":first(user,"security","cipher"))
            .put("net",q.getOrDefault("type","tcp")).put("type",q.getOrDefault("headerType","none")).put("tls",q.getOrDefault("security","none"));
        for(String key:new String[]{"host","path","sni","alpn","fp","serviceName","authority","mode","ech","extra","seed","mtu","tti"})if(q.containsKey(key))vm.put(key,q.get(key));
        String encoded=Base64.getEncoder().encodeToString(vm.toString().getBytes(StandardCharsets.UTF_8));
        return Profile.parse("vmess://"+encoded+query(q));
    }
    private static String headerHost(JSONObject headers){return csv(headers.has("Host")?headers.opt("Host"):headers.opt("host"));}
    private static void onlyHostHeader(JSONObject headers){Iterator<String> it=headers.keys();while(it.hasNext())if(!"host".equalsIgnoreCase(it.next()))throw new IllegalArgumentException();}
    private static void xrayTls(JSONObject stream,Map<String,String> q){
        String security=first(stream,"security");if(security.isEmpty())security="none";
        if(!Arrays.asList("none","tls","reality").contains(security))throw new IllegalArgumentException();
        q.put("security",security);
        JSONObject t=obj(stream,"reality".equals(security)?"realitySettings":"tlsSettings");
        reject(t,"certificates","certificate","certificateFile");
        if(on(t,"disableSNI")||on(t,"allowInsecureIfPinnedPeerCertificate"))throw new IllegalArgumentException();
        copy(q,t,"sni","serverName");copy(q,t,"fp","fingerprint");list(q,t,"alpn","alpn");
        if(on(t,"allowInsecure"))q.put("allowInsecure","1");
        if("reality".equals(security)){
            put(q,"pbk",req(first(t,"publicKey","password")));copy(q,t,"sid","shortId");copy(q,t,"spx","spiderX");copy(q,t,"pqv","mldsa65Verify");
        }else if("tls".equals(security)){
            if(t.has("pinnedPeerCertSha256")){Object p=t.opt("pinnedPeerCertSha256");if(p instanceof JSONArray&&((JSONArray)p).length()!=1)throw new IllegalArgumentException();list(q,t,"pcs","pinnedPeerCertSha256");}
            copy(q,t,"vcn","verifyPeerCertByName");
            String ech=first(t,"echConfigList");if(!ech.isEmpty()){if(ech.contains("://"))throw new IllegalArgumentException();q.put("ech",ech);}
        }
    }
    private static Map<String,String> xrayTransport(JSONObject out){
        reject(out,"proxySettings");
        String bind=first(out,"sendThrough");if(!bind.isEmpty()&&!"0.0.0.0".equals(bind)&&!"::".equals(bind))throw new IllegalArgumentException();
        if(on(obj(out,"mux"),"enabled"))throw new IllegalArgumentException();
        JSONObject st=obj(out,"streamSettings"),sock=obj(st,"sockopt");
        reject(sock,"dialerProxy","interface");
        if(sock.optInt("mark",0)!=0)throw new IllegalArgumentException();
        Map<String,String> q=new LinkedHashMap<>();
        String net=first(st,"network");if(net.isEmpty())net="tcp";
        if("splithttp".equals(net))net="xhttp";
        if("websocket".equals(net))net="ws";
        if(!Arrays.asList("tcp","raw","ws","grpc","httpupgrade","xhttp","http","h2","kcp","mkcp","hysteria").contains(net))throw new IllegalArgumentException();
        q.put("type",net);xrayTls(st,q);
        JSONObject t=obj(st,net+"Settings");
        if("raw".equals(net)&&!st.has("rawSettings"))t=obj(st,"tcpSettings");
        if("xhttp".equals(net)&&!st.has("xhttpSettings"))t=obj(st,"splithttpSettings");
        if("tcp".equals(net)||"raw".equals(net)){
            JSONObject hdr=obj(t,"header");String kind=first(hdr,"type");
            if(!kind.isEmpty()&&!"none".equals(kind)){
                if(!"http".equals(kind))throw new IllegalArgumentException();
                q.put("headerType","http");JSONObject request=obj(hdr,"request");list(q,request,"path","path");
                JSONObject headers=obj(request,"headers");put(q,"host",headerHost(headers));
            }
        }else if("grpc".equals(net)){
            copy(q,t,"serviceName","serviceName");copy(q,t,"authority","authority");if(on(t,"multiMode"))q.put("mode","multi");
        }else if("kcp".equals(net)||"mkcp".equals(net)){
            for(String k:new String[]{"mtu","tti","uplinkCapacity","downlinkCapacity","cwndMultiplier","maxSendingWindow","seed"})copy(q,t,k,k);
            copy(q,obj(t,"header"),"headerType","type");
        }else{
            copy(q,t,"path","path");list(q,t,"host","host");JSONObject headers=obj(t,"headers");onlyHostHeader(headers);
            put(q,"host",headerHost(headers));copy(q,t,"mode","mode");copy(q,t,"ed","maxEarlyData");copy(q,t,"eh","earlyDataHeaderName");
            if(t.optJSONObject("extra")!=null)q.put("extra",t.optJSONObject("extra").toString());
        }
        if(st.has("finalmask")||st.has("finalMask"))throw new IllegalArgumentException();
        for(String[] pair:new String[][]{{"tcpFastOpen","socketTcpFastOpen"},{"tcpMptcp","socketTcpMptcp"},{"tcpKeepAliveIdle","socketKeepAliveIdle"},{"tcpKeepAliveInterval","socketKeepAliveInterval"}}){
            Object v=sock.opt(pair[0]);if(v instanceof Boolean||v instanceof Number)q.put(pair[1],v.toString());
        }
        return q;
    }
    private void xray(JSONObject out,String name)throws JSONException{
        String kind=first(out,"protocol").toLowerCase(Locale.ROOT);
        if(!Arrays.asList("vless","vmess","trojan","shadowsocks","socks","hysteria","hysteria2","wireguard").contains(kind)){meta.ignored++;return;}
        JSONObject settings=out.getJSONObject("settings");
        Map<String,String> q=xrayTransport(out);
        if("wireguard".equals(kind)){wireguard(settings,name,true);return;}
        JSONArray endpoints=settings.optJSONArray(("vless".equals(kind)||"vmess".equals(kind))?"vnext":"servers");
        if(endpoints==null)endpoints=new JSONArray().put(settings);
        for(int i=0;i<endpoints.length();i++){
            JSONObject ep=endpoints.optJSONObject(i);if(ep==null){meta.ignored++;continue;}
            try{
                String server=req(first(ep,"address","server"));int p=port(ep,"port","server_port");
                JSONArray users=ep.optJSONArray("users");if(users==null)users=new JSONArray().put(ep);
                for(int j=0;j<users.length();j++){
                    JSONObject u=users.optJSONObject(j);if(u==null){meta.ignored++;continue;}
                    try{
                        Map<String,String> v=new LinkedHashMap<>(q);String auth="",scheme=kind;
                        if("vmess".equals(kind)){add(vmess(server,p,u,name,v));continue;}
                        if("vless".equals(kind)){
                            auth=enc(UUID.fromString(req(first(u,"id","uuid"))).toString());copy(v,u,"flow","flow");copy(v,u,"encryption","encryption");
                        }else if("trojan".equals(kind))auth=enc(req(first(u,"password")));
                        else if("shadowsocks".equals(kind)){scheme="ss";auth=enc(req(first(u,"method")))+":"+enc(req(first(u,"password")));}
                        else if("socks".equals(kind)){
                            String user=first(u,"user","username"),pass=first(u,"pass","password");
                            if(!user.isEmpty()||!pass.isEmpty())auth=enc(req(user))+":"+enc(pass);
                        }else{
                            if("hysteria".equals(kind)&&settings.optInt("version",0)!=2)throw new IllegalArgumentException();
                            scheme="hysteria2";String password=first(u,"password","auth");
                            if(password.isEmpty())password=first(obj(obj(out,"streamSettings"),"hysteriaSettings"),"auth");
                            auth=enc(req(password));v.remove("type");
                            if(!"tls".equals(v.get("security")))throw new IllegalArgumentException();
                        }
                        add(uri(scheme,auth,server,p,name,v));
                    }catch(JSONException|IllegalArgumentException invalid){meta.ignored++;}
                }
            }catch(IllegalArgumentException invalid){meta.ignored++;}
        }
    }
    private static void singTls(JSONObject o,Map<String,String> q,boolean clash){
        JSONObject t=obj(o,"tls");
        boolean implicit=Arrays.asList("trojan","hysteria2","hy2","tuic").contains(first(o,"type"));
        boolean tls=clash?(o.has("tls")?on(o,"tls"):implicit):on(t,"enabled");
        JSONObject reality=clash?obj(o,"reality-opts"):obj(t,"reality");
        boolean real=clash?present(reality,"public-key"):on(reality,"enabled");
        reject(t,"certificate","certificate_path","certificate_public_key_sha256","client_certificate","client_key","client_certificate_path","client_key_path");
        if(on(t,"disable_sni"))throw new IllegalArgumentException();
        if(real&&!tls)throw new IllegalArgumentException();
        q.put("security",real?"reality":tls?"tls":"none");
        if(clash){copy(q,o,"sni","servername","sni");copy(q,o,"fp","client-fingerprint");list(q,o,"alpn","alpn");if(on(o,"skip-cert-verify"))q.put("insecure","1");}
        else{
            copy(q,t,"sni","server_name");list(q,t,"alpn","alpn");
            if(on(t,"insecure"))q.put("insecure","1");
            JSONObject utls=obj(t,"utls");if(on(utls,"enabled"))copy(q,utls,"fp","fingerprint");
            else if(utls.has("enabled"))q.put("fp","unsafe");
            if(on(t,"fragment"))q.put("tlsFragment","true");
            if(on(t,"record_fragment"))q.put("tlsRecordFragment","true");
            copy(q,t,"tlsFragmentFallbackDelay","fragment_fallback_delay");
            JSONObject ech=obj(t,"ech");
            if(on(ech,"enabled")){
                reject(ech,"config_path");
                JSONArray configs=ech.optJSONArray("config");
                if(configs==null||configs.length()==0)q.put("ech","auto");
                else{StringBuilder pem=new StringBuilder();for(int i=0;i<configs.length();i++){if(i>0)pem.append('\n');pem.append(configs.optString(i));}q.put("ech",pem.toString());}
            }
        }
        if(real){put(q,"pbk",req(first(reality,"public_key","public-key")));copy(q,reality,"sid","short_id","short-id");}
    }
    private static Map<String,String> singTransport(JSONObject o,boolean clash){
        reject(o,"detour","dialer-proxy","bind_interface","inet4_bind_address","inet6_bind_address","routing_mark");
        if(on(obj(o,"multiplex"),"enabled"))throw new IllegalArgumentException();
        Map<String,String> q=new LinkedHashMap<>();JSONObject t=obj(o,"transport");
        String net=clash?first(o,"network"):first(t,"type");if(net.isEmpty())net="tcp";
        if(!Arrays.asList("tcp","raw","ws","grpc","http","h2","httpupgrade","xhttp").contains(net))throw new IllegalArgumentException();
        q.put("type",net);singTls(o,q,clash);
        if(clash){
            if("ws".equals(net)){t=obj(o,"ws-opts");copy(q,t,"ed","max-early-data");copy(q,t,"eh","early-data-header-name");}
            else if("grpc".equals(net))t=obj(o,"grpc-opts");
            else if("http".equals(net))t=obj(o,"http-opts");
            else if("h2".equals(net))t=obj(o,"h2-opts");
        }
        if("grpc".equals(net))copy(q,t,"serviceName","service_name","grpc-service-name");
        else{
            list(q,t,"path","path");list(q,t,"host","host");JSONObject hdr=obj(t,"headers");onlyHostHeader(hdr);put(q,"host",headerHost(hdr));
            copy(q,t,"ed","max_early_data");copy(q,t,"eh","early_data_header_name");
        }
        return q;
    }
    private void singOrClash(JSONObject o,String name)throws JSONException{
        String kind=first(o,"type").toLowerCase(Locale.ROOT);
        boolean clash=!o.has("server_port")&&o.has("port");
        if("wireguard".equals(kind)){wireguard(o,name,false);return;}
        if("shadowsocks".equals(kind))kind="ss";
        if("socks5".equals(kind))kind="socks";
        if("hy2".equals(kind))kind="hysteria2";
        if(!Arrays.asList("vless","vmess","trojan","ss","socks","hysteria2","tuic","ssh").contains(kind)){meta.ignored++;return;}
        String server=req(first(o,"server"));int p=port(o,"server_port","port");
        Map<String,String> q=singTransport(o,clash);String auth="";
        if("vmess".equals(kind)){add(vmess(server,p,o,name,q));return;}
        if("vless".equals(kind)){auth=enc(UUID.fromString(req(first(o,"uuid"))).toString());copy(q,o,"flow","flow");copy(q,o,"packetEncoding","packet_encoding","packet-encoding");}
        else if("ss".equals(kind)){reject(o,"plugin","plugin_opts","plugin-opts");auth=enc(req(first(o,"method","cipher")))+":"+enc(req(first(o,"password")));}
        else if("socks".equals(kind)){String user=first(o,"username","user"),pass=first(o,"password");if(!user.isEmpty()||!pass.isEmpty())auth=enc(req(user))+":"+enc(pass);if(present(o,"version")&&!"5".equals(first(o,"version")))throw new IllegalArgumentException();}
        else if("ssh".equals(kind)){reject(o,"private_key","private_key_path");auth=enc(req(first(o,"user","username")))+":"+enc(req(first(o,"password")));list(q,o,"host_key","host_key");if(!q.containsKey("host_key"))throw new IllegalArgumentException();}
        else if("tuic".equals(kind)){
            auth=enc(UUID.fromString(req(first(o,"uuid"))).toString())+":"+enc(req(first(o,"password")));
            copy(q,o,"congestion_control","congestion_control","congestion-controller");copy(q,o,"udp_relay_mode","udp_relay_mode","udp-relay-mode");q.remove("type");
            if(!"tls".equals(q.get("security")))throw new IllegalArgumentException();
        }else{
            auth=enc(req(first(o,"password","auth")));
            if("hysteria2".equals(kind)){
                q.remove("type");JSONObject obfs=obj(o,"obfs");String ob=first(obfs,"type");if(ob.isEmpty())ob=first(o,"obfs");
                if(!ob.isEmpty()){q.put("obfs",ob);String pw=first(obfs,"password");if(pw.isEmpty())pw=first(o,"obfs-password");q.put("obfs-password",req(pw));}
                list(q,o,"mport","server_ports");copy(q,o,"hopInterval","hop_interval");copy(q,o,"upmbps","up_mbps");copy(q,o,"downmbps","down_mbps");
                if(!"tls".equals(q.get("security")))throw new IllegalArgumentException();
            }
        }
        add(uri(kind,auth,server,p,name,q));
    }
    private void wireguard(JSONObject o,String name,boolean xray)throws JSONException{
        JSONArray peers=o.optJSONArray("peers");if(peers==null||peers.length()!=1)throw new IllegalArgumentException();
        JSONObject peer=peers.getJSONObject(0);String server;int p;
        if(xray){URI ep=URI.create("https://"+req(first(peer,"endpoint")));server=req(ep.getHost());p=ep.getPort();if(p<1||p>65535)throw new IllegalArgumentException();}
        else{server=req(first(peer,"address"));p=port(peer,"port");}
        Map<String,String> q=new LinkedHashMap<>();
        q.put("publickey",req(first(peer,"publicKey","public_key")));copy(q,peer,"presharedkey","preSharedKey","pre_shared_key");
        list(q,o,"address","address");if(!q.containsKey("address"))throw new IllegalArgumentException();
        list(q,o,"reserved","reserved");if(!q.containsKey("reserved"))list(q,peer,"reserved","reserved");copy(q,o,"mtu","mtu");
        list(q,o,"dns","remoteDNS");list(q,peer,"allowedips","allowed_ips");
        if(q.containsKey("allowedips")&&!"0.0.0.0/0,::/0".equals(q.get("allowedips")))throw new IllegalArgumentException();
        add(uri("wireguard",enc(req(first(o,"secretKey","private_key"))),server,p,name,q));
    }
}
