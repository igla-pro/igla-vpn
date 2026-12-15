package pro.igla.vpn;

import java.util.Base64;
import org.json.*;

/** Isolated QA-only userspace WireGuard endpoint on the active sing-box core.
 * No production API, UI, persisted setting or subscription activation.
 * Only documentation-address fixtures may be forwarded. The native listener's
 * exact interface binding is NOT qualified for production LAN use. */
final class WireguardExperiment {
 static final String TAG="wg-exp-qa";
 static final int PORT=51820;
 private final String serverPrivate,peerPublic;
 WireguardExperiment(String privateKey,String publicKey){
  serverPrivate=key(privateKey);peerPublic=key(publicKey);
 }
 private static String key(String s){
  if(s==null||!s.matches("[A-Za-z0-9+/]{43}="))throw new IllegalArgumentException("Invalid WireGuard key");
  byte[] raw=Base64.getDecoder().decode(s);
  if(raw.length!=32||!Base64.getEncoder().encodeToString(raw).equals(s))throw new IllegalArgumentException("Invalid WireGuard key");
  int any=0;for(byte b:raw)any|=b;java.util.Arrays.fill(raw,(byte)0);
  if(any==0)throw new IllegalArgumentException("Zero WireGuard key");
  return s;
 }
 private static JSONArray arr(String... s){return new JSONArray(java.util.Arrays.asList(s));}
 String compile(String config)throws JSONException{
  JSONObject root=new JSONObject(config);
  JSONArray out=root.getJSONArray("outbounds");
  JSONObject proxy=null;
  for(int i=0;i<out.length();i++)if("proxy".equals(out.getJSONObject(i).optString("tag")))proxy=out.getJSONObject(i);
  // The experiment cannot turn an arbitrary profile into a public VPN server.
  if(proxy==null||!"socks".equals(proxy.optString("type"))||!"10.0.2.2".equals(proxy.optString("server"))||proxy.optInt("server_port")!=1081)
   throw new IllegalArgumentException("WireGuard QA requires the isolated fixture");
  JSONArray endpoints=root.optJSONArray("endpoints");
  if(endpoints!=null&&endpoints.length()!=0)throw new IllegalArgumentException("Existing endpoints not supported in experiment");
  JSONObject peer=new JSONObject().put("public_key",peerPublic).put("allowed_ips",arr("10.77.0.2/32","fd77:6967:6c61::2/128"));
  JSONObject ep=new JSONObject().put("type","wireguard").put("tag",TAG).put("system",false)
   .put("address",arr("10.77.0.1/24","fd77:6967:6c61::1/64")).put("mtu",1280)
   .put("listen_port",PORT).put("private_key",serverPrivate).put("peers",new JSONArray().put(peer))
   .put("udp_timeout","15s").put("workers",1);
  root.put("endpoints",new JSONArray().put(ep));
  JSONObject route=root.getJSONObject("route");JSONArray old=route.optJSONArray("rules");
  JSONArray rules=new JSONArray()
   .put(new JSONObject().put("inbound",TAG).put("network",arr("tcp","udp"))
    .put("ip_cidr",arr("198.51.100.42/32","2001:db8::42/128","198.51.100.53/32"))
    .put("action","route").put("outbound","proxy"))
   .put(new JSONObject().put("inbound",TAG).put("action","reject"));
  if(old!=null)for(int i=0;i<old.length();i++)rules.put(old.get(i));
  route.put("rules",rules);
  // The native netstack may hijack DNS on its own. Force its only DNS upstream
  // to the reserved fixture over proxy, never the Android resolver.
  root.put("dns",new JSONObject().put("servers",new JSONArray().put(new JSONObject()
   .put("type","udp").put("tag","vpn-dns").put("server","198.51.100.53").put("server_port",53).put("detour","proxy")))
   .put("final","vpn-dns"));
  return root.toString();
 }
}
