package pro.igla.vpn;
import org.json.*;
/** IPv4 transparent bridge to the authenticated private inlet of the active core, no WAN outbound. */
final class GatewayAttachedConfig {
 static String create(int port,String user,String password,int mtu,boolean udp)throws JSONException{
  if(port<1024||port>65535||user==null||password==null||!user.matches("[a-f0-9-]{36}")||!password.matches("[a-f0-9-]{36}")||mtu<1280||mtu>1500)throw new IllegalArgumentException("BRIDGE_CONFIG");
  JSONObject server=new JSONObject().put("address","127.0.0.1").put("port",port).put("users",new JSONArray().put(new JSONObject().put("user",user).put("pass",password)));
  JSONObject tun=new JSONObject().put("protocol","tun").put("tag","tun").put("settings",new JSONObject().put("name","gateway0").put("mtu",mtu));
  JSONArray out=new JSONArray().put(new JSONObject().put("protocol","blackhole").put("tag","block")).put(new JSONObject().put("protocol","socks").put("tag","active-vpn").put("settings",new JSONObject().put("servers",new JSONArray().put(server))));
  JSONArray rules=new JSONArray();
  if(!udp)rules.put(new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("tun")).put("ip",new JSONArray().put("0.0.0.0/0")).put("network","udp").put("port","53").put("outboundTag","active-vpn"));
  rules.put(new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("tun")).put("ip",new JSONArray().put("0.0.0.0/0")).put("network",udp?"tcp,udp":"tcp").put("outboundTag","active-vpn"));
  return new JSONObject().put("log",new JSONObject().put("loglevel","none")).put("inbounds",new JSONArray().put(tun)).put("outbounds",out).put("routing",new JSONObject().put("rules",rules)).toString();
 }
 private GatewayAttachedConfig(){}
}
