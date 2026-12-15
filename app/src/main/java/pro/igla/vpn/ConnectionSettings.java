package pro.igla.vpn;
import org.json.*;

/** Live TUN settings. Scans and isolated checks retain baseline settings. */
final class ConnectionSettings {
    final int mtu,probeSeconds;
    final boolean sniff,keepAlive,tfo,mux;
    final int keepIdle,keepInterval;
    ConnectionSettings(int mtu,int probeSeconds,boolean sniff) {
        this(mtu,probeSeconds,sniff,false,60,15,false,false);
    }
    ConnectionSettings(int mtu,int probeSeconds,boolean sniff,boolean keepAlive,int keepIdle,int keepInterval,boolean tfo,boolean mux) {
        if(mtu<1280||mtu>1500)throw new IllegalArgumentException("MTU: от 1280 до 1500");
        if(probeSeconds<6||probeSeconds>60)throw new IllegalArgumentException("HTTPS-проверка: от 6 до 60 секунд");
        if(keepIdle<5||keepIdle>3600||keepInterval<1||keepInterval>300)throw new IllegalArgumentException("Keep Alive: ожидание 5–3600, интервал 1–300 секунд");
        this.mtu=mtu;this.probeSeconds=probeSeconds;this.sniff=sniff;
        this.keepAlive=keepAlive;this.keepIdle=keepIdle;this.keepInterval=keepInterval;this.tfo=tfo;this.mux=mux;
    }
    static ConnectionSettings defaults(){return new ConnectionSettings(XrayConfig.MTU,18,false);}
    String serialize() throws JSONException {
        return new JSONObject().put("version",1).put("mtu",mtu).put("probeSeconds",probeSeconds).put("sniff",sniff)
            .put("keepAlive",keepAlive).put("keepIdle",keepIdle).put("keepInterval",keepInterval).put("tfo",tfo).put("mux",mux).toString();
    }
    static ConnectionSettings deserialize(String saved) throws JSONException {
        JSONObject j=new JSONObject(saved);
        if(j.getInt("version")!=1)throw new JSONException("connection settings version");
        return new ConnectionSettings(j.getInt("mtu"),j.getInt("probeSeconds"),j.getBoolean("sniff"),
            j.optBoolean("keepAlive",false),j.optInt("keepIdle",60),j.optInt("keepInterval",15),j.optBoolean("tfo",false),j.optBoolean("mux",false));
    }
    /** Apply outbound options before BOTH preflight and real tunnel. Reject unsupported
     * combinations rather than silently connecting without the requested options. */
    static String compileOutbound(String base,boolean xray,ConnectionSettings o) throws JSONException,XrayConfig.InvalidProfile {
        if(!o.keepAlive&&!o.tfo&&!o.mux)return base;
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
        if(!java.util.Arrays.asList("vless","vmess","trojan","shadowsocks","socks","ssh").contains(protocol)
            ||!java.util.Arrays.asList("tcp","raw","ws","websocket","grpc","httpupgrade","http","h2").contains(network))
            throw new XrayConfig.InvalidProfile("TCP/Mux: выбранный транспорт не поддерживается");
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
            if(o.keepAlive)socket.put("tcpKeepAliveIdle",o.keepIdle).put("tcpKeepAliveInterval",o.keepInterval);
            if(o.tfo)socket.put("tcpFastOpen",true);
        } else if(!xray) {
            if(o.keepAlive)proxy.put("tcp_keep_alive",o.keepIdle+"s").put("tcp_keep_alive_interval",o.keepInterval+"s");
            if(o.tfo)proxy.put("tcp_fast_open",true);
        }
        return root.toString();
    }
    static String compile(String base,boolean xray,ConnectionSettings options) throws JSONException {
        if(options.mtu==XrayConfig.MTU&&!options.sniff)return base;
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
        return root.toString();
    }
}
