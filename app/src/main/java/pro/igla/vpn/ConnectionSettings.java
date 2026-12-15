package pro.igla.vpn;
import org.json.*;

/** Live TUN settings. Scans and isolated checks retain baseline settings. */
final class ConnectionSettings {
    final int mtu,probeSeconds;
    final boolean sniff;
    ConnectionSettings(int mtu,int probeSeconds,boolean sniff) {
        if(mtu<1280||mtu>1500)throw new IllegalArgumentException("MTU: от 1280 до 1500");
        if(probeSeconds<6||probeSeconds>60)throw new IllegalArgumentException("HTTPS-проверка: от 6 до 60 секунд");
        this.mtu=mtu;this.probeSeconds=probeSeconds;this.sniff=sniff;
    }
    static ConnectionSettings defaults(){return new ConnectionSettings(XrayConfig.MTU,18,false);}
    String serialize() throws JSONException {
        return new JSONObject().put("version",1).put("mtu",mtu).put("probeSeconds",probeSeconds).put("sniff",sniff).toString();
    }
    static ConnectionSettings deserialize(String saved) throws JSONException {
        JSONObject j=new JSONObject(saved);
        if(j.getInt("version")!=1)throw new JSONException("connection settings version");
        return new ConnectionSettings(j.getInt("mtu"),j.getInt("probeSeconds"),j.getBoolean("sniff"));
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
