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
    private static String compile(String exitConfig,String entryConfig,boolean xray,boolean byeDpi) throws JSONException,XrayConfig.InvalidProfile {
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
            if(!"tcp".equals(network)&&!"raw".equals(network))
                throw new XrayConfig.InvalidProfile("Цепочка: выходной транспорт должен быть TCP");
            if(!es.optString("flow","").isEmpty()&&(!byeDpi||!"xtls-rprx-vision".equals(es.optString("flow"))))
                throw new XrayConfig.InvalidProfile("Цепочка: Vision пока не поддерживается");
            JSONObject sock=stream.optJSONObject("sockopt");
            if(sock==null){sock=new JSONObject();stream.put("sockopt",sock);}
            if(sock.has("dialerProxy"))throw new XrayConfig.InvalidProfile("Цепочка уже задана");
            sock.put("dialerProxy",ENTRY);
        }else{
            exitHost=exit.optString("server");entryHost=entry.optString("server");
            exitPort=exit.optInt("server_port");entryPort=entry.optInt("server_port");
            if(exit.has("transport")||(!exit.optString("flow","").isEmpty()&&(!byeDpi||!"xtls-rprx-vision".equals(exit.optString("flow"))))||exit.has("detour"))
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
        return "vless".equals(protocol)||(byeDpi&&"trojan".equals(protocol));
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
