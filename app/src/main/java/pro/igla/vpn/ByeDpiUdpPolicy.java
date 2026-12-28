package pro.igla.vpn;

import android.content.SharedPreferences;
import org.json.*;
import java.util.Arrays;

/** Explicit UDP egress choice; never fall back to direct on an unavailable VPN. */
enum ByeDpiUdpPolicy {
    VPN("Через VPN"), DIRECT("Напрямую"), BLOCK("Блокировать"), BYEDPI("Через ByeDPI");
    final String label;
    ByeDpiUdpPolicy(String label){this.label=label;}
    static ByeDpiUdpPolicy read(SharedPreferences prefs){
        try{return valueOf(prefs.getString("udp_policy",VPN.name()));}
        catch(IllegalArgumentException|ClassCastException invalid){return VPN;}
    }
    private static final String NO_VPN_POLICY="no_vpn_udp_policy_v1";
    // noVPN has no remote VPN exit. Keep this choice independent of VPN/whitelist UDP.
    static ByeDpiUdpPolicy readNoVpn(SharedPreferences prefs,boolean dpi,boolean relay){
        ByeDpiUdpPolicy legacy=read(prefs);
        ByeDpiUdpPolicy fallback=legacy==VPN?(relay?VPN:DIRECT):legacy;
        ByeDpiUdpPolicy selected;
        try{selected=valueOf(prefs.getString(NO_VPN_POLICY,fallback.name()));}
        catch(IllegalArgumentException|ClassCastException invalid){selected=fallback;}
        if(selected==BYEDPI&&!dpi)return DIRECT;
        if(selected==VPN&&(!relay||dpi))return prefs.contains(NO_VPN_POLICY)?BLOCK:DIRECT;
        return selected;
    }
    static ByeDpiUdpPolicy effectiveNoVpn(SharedPreferences prefs,boolean allowUdp,boolean dpi,boolean relay){
        return allowUdp?readNoVpn(prefs,dpi,relay):BLOCK;
    }
    void saveNoVpn(SharedPreferences prefs){prefs.edit().putString(NO_VPN_POLICY,name()).apply();}
    static final String VPN_POLICY="vpn_udp_policy_v1";
    static ByeDpiUdpPolicy readVpn(SharedPreferences prefs){
        try{return valueOf(prefs.getString(VPN_POLICY,read(prefs).combined().name())).combined();}
        catch(IllegalArgumentException|ClassCastException invalid){return VPN;}
    }
    void saveVpn(SharedPreferences prefs){prefs.edit().putString(VPN_POLICY,combined().name()).apply();}
    void save(SharedPreferences prefs){prefs.edit().putString("udp_policy",name()).apply();}
    static boolean supports(Profile p){
        return p!=null&&Arrays.asList("vless","vmess","trojan","ss","hy2","hysteria2","tuic","wireguard","socks").contains(p.protocol);
    }
    static final String REMOTE="byedpi-udp-vpn", DIRECT_TAG="byedpi-udp-direct", BLOCK_TAG="byedpi-udp-block";
    static JSONArray arr(String value){return new JSONArray().put(value);}
    static JSONObject xroute(String tag,String target)throws JSONException{
        return new JSONObject().put("type","field").put("inboundTag",arr(tag)).put("outboundTag",target);
    }
    static String target(ByeDpiUdpPolicy policy,String vpnTag){
        return policy==BYEDPI?"proxy":policy==VPN?vpnTag:policy==DIRECT?DIRECT_TAG:BLOCK_TAG;
    }
    void appendOutbounds(JSONArray out,boolean xray)throws JSONException{
        if(this==DIRECT)out.put(new JSONObject().put(xray?"protocol":"type",xray?"freedom":"direct").put("tag",DIRECT_TAG));
        if(this==BLOCK&&xray)out.put(new JSONObject().put("protocol","blackhole").put("tag",BLOCK_TAG));
    }
    JSONObject rule(boolean xray,String vpnTag)throws JSONException{
        if(xray)return xroute("tun",target(this,vpnTag)).put("network","udp").put("port","1-52,54-65535");
        JSONObject r=new JSONObject().put("inbound","tun").put("network","udp")
            .put("port_range",new JSONArray().put("1:52").put("54:65535"));
        return this==BLOCK?r.put("action","reject"):r.put("action","route").put("outbound",target(this,vpnTag));
    }
    // A local UDP relay is a standalone-mode choice; combined mode retains VPN privacy.
    ByeDpiUdpPolicy combined(){return this==BYEDPI?VPN:this;}
    /** Combined VPN: preserve DNS rules and global IP/UDP restrictions (applied afterward). */
    String applyCombined(String config,boolean xray)throws JSONException{
        if(this==BYEDPI)return VPN.applyCombined(config,xray);
        JSONObject root=new JSONObject(config);
        JSONArray out=root.getJSONArray("outbounds");
        if(!"proxy".equals(out.getJSONObject(0).optString("tag")))throw new JSONException("ByeDPI: no VPN outbound");
        appendOutbounds(out,xray);
        JSONObject route=root.optJSONObject(xray?"routing":"route");
        if(route==null){route=new JSONObject();root.put(xray?"routing":"route",route);}
        JSONArray previous=route.optJSONArray("rules");
        // Explicit non-DNS UDP policy comes before split-routing fallback.
        JSONArray rules=new JSONArray().put(rule(xray,"proxy"));
        if(previous!=null)for(int i=0;i<previous.length();i++)rules.put(previous.getJSONObject(i));
        route.put("rules",rules);
        return root.toString();
    }
}
