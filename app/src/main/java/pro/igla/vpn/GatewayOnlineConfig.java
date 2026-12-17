package pro.igla.vpn;
import org.json.*;
/** Only selected structured VPN profile plus fixed synthetic test destinations.
 * No raw configuration, direct outbound, arbitrary DNS server or catch-all route. */
final class GatewayOnlineConfig {
 static final String V4="1.1.1.1",V6="2606:4700:4700::1111",HOST="cloudflare-dns.com";
 static final String LOCAL4="203.0.113.1/30",LOCAL6="2001:db8:15::1/64";
 static String create(Profile p,boolean sing)throws Exception{return create(p,sing,false);}
 static String create(Profile p,boolean sing,boolean ipv4Only)throws Exception{
  if(p==null||!java.util.Arrays.asList("vless","vmess","trojan","ss").contains(p.protocol))throw new IllegalArgumentException("Online QA supports VLESS, VMess, Trojan, SS");
  JSONObject root=new JSONObject(sing?SingBoxConfig.create(p):XrayConfig.createProbe(p));
  JSONObject proxy=root.getJSONArray("outbounds").getJSONObject(0);
  if(!"proxy".equals(proxy.optString("tag")))throw new SecurityException("Missing proxy outbound");
  String type=proxy.optString(sing?"type":"protocol");
  if(!java.util.Arrays.asList("vless","vmess","trojan","shadowsocks").contains(type))throw new SecurityException("Unsupported proxy outbound");
  root.remove("dns");root.remove("endpoints");
  JSONArray rules=new JSONArray();
  if(sing){
   // Hostname resolution is allowed only for the server bootstrap, not the test client.
   if(proxy.has("domain_resolver"))root.put("dns",new JSONObject().put("servers",new JSONArray().put(new JSONObject().put("type","https").put("tag","bootstrap").put("server",V4))).put("final","bootstrap"));
   root.put("log",new JSONObject().put("level","error"));
   root.put("inbounds",new JSONArray().put(new JSONObject().put("type","tun").put("tag","tun").put("address",new JSONArray().put(LOCAL4).put(LOCAL6)).put("mtu",1500).put("auto_route",true).put("stack","system").put("dns_mode","disabled")));
   root.put("outbounds",new JSONArray().put(proxy));
   for(String network:new String[]{"tcp","udp"})rules.put(new JSONObject().put("inbound","tun").put("network",network).put("ip_cidr",destinations(ipv4Only)).put("port",network.equals("tcp")?new JSONArray().put(443).put(53):new JSONArray().put(53)).put("action","route").put("outbound","proxy"));
   rules.put(new JSONObject().put("action","reject"));root.put("route",new JSONObject().put("auto_detect_interface",true).put("rules",rules).put("final","proxy"));
  }else{
   root.put("log",new JSONObject().put("loglevel","none"));
   root.put("outbounds",new JSONArray().put(new JSONObject().put("protocol","blackhole").put("tag","block")).put(proxy));
   for(String network:new String[]{"tcp","udp"})rules.put(new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("tun")).put("network",network).put("ip",destinations(ipv4Only)).put("port",network.equals("tcp")?"443,53":"53").put("outboundTag","proxy"));
   root.put("routing",new JSONObject().put("rules",rules));
  }
  return root.toString();
 }
 static String createExternal(Profile p,boolean sing,String speedIp,int controlPort,int localPort)throws Exception{
  if(!GatewayExternalPolicy.publicV4(speedIp)||(controlPort!=GatewayExternalPolicy.X_PORT&&controlPort!=GatewayExternalPolicy.S_PORT)||localPort<1024||localPort>65535)throw new SecurityException("External fixture parameters");
  JSONObject root=new JSONObject(create(p,sing,true));
  JSONArray rules=sing?root.getJSONObject("route").getJSONArray("rules"):root.getJSONObject("routing").getJSONArray("rules");
  JSONArray next=new JSONArray();
  if(sing){
   root.getJSONArray("inbounds").getJSONObject(0).put("address",new JSONArray().put("192.0.2.2/24"));
   root.getJSONArray("outbounds").put(new JSONObject().put("type","direct").put("tag","qa-control"));
   next.put(new JSONObject().put("inbound","tun").put("network","udp").put("ip_cidr",new JSONArray().put(GatewayExternalPolicy.CONTROL+"/32")).put("port",new JSONArray().put(controlPort)).put("action","route").put("outbound","qa-control").put("override_address","127.0.0.1").put("override_port",localPort));
   next.put(new JSONObject().put("inbound","tun").put("network","tcp").put("ip_cidr",new JSONArray().put(speedIp+"/32")).put("port",new JSONArray().put(443)).put("action","route").put("outbound","proxy"));
  }else{
   root.getJSONArray("outbounds").put(new JSONObject().put("protocol","freedom").put("tag","qa-control").put("settings",new JSONObject().put("redirect","127.0.0.1:"+localPort)));
   next.put(new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("tun")).put("network","udp").put("ip",new JSONArray().put(GatewayExternalPolicy.CONTROL+"/32")).put("port",Integer.toString(controlPort)).put("outboundTag","qa-control"));
   next.put(new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("tun")).put("network","tcp").put("ip",new JSONArray().put(speedIp+"/32")).put("port","443").put("outboundTag","proxy"));
  }
  for(int i=0;i<rules.length();i++)next.put(rules.get(i));
  root.getJSONObject(sing?"route":"routing").put("rules",next);return root.toString();
 }
 /** Explicitly consented manual lab only; no direct outbound for client traffic. */
 static String createManual(Profile p,boolean sing)throws Exception{
  JSONObject root=new JSONObject(create(p,sing,true));JSONArray rules=new JSONArray();
  if(sing){
   root.getJSONArray("inbounds").getJSONObject(0).put("address",new JSONArray().put("192.0.2.2/24"));
   for(String network:new String[]{"tcp","udp"})rules.put(new JSONObject().put("inbound","tun").put("network",network).put("ip_cidr",new JSONArray().put("0.0.0.0/0")).put("action","route").put("outbound","proxy"));
   rules.put(new JSONObject().put("action","reject"));root.getJSONObject("route").put("rules",rules);
  }else{
   for(String network:new String[]{"tcp","udp"})rules.put(new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("tun")).put("network",network).put("ip",new JSONArray().put("0.0.0.0/0")).put("outboundTag","proxy"));
   root.getJSONObject("routing").put("rules",rules);
  }
  return root.toString();
 }
 static String createPhone(Profile p,boolean sing)throws Exception{
  JSONObject root=new JSONObject(createManual(p,sing));
  if(sing)root.getJSONArray("inbounds").getJSONObject(0).put("address",new JSONArray().put(GatewayCombinedPolicy.PHONE_CIDR).put(GatewayCombinedPolicy.PHONE6_CIDR));
  return root.toString();
 }
 private static JSONArray destinations(boolean ipv4Only){JSONArray a=new JSONArray().put(V4+"/32");if(!ipv4Only)a.put(V6+"/128");return a;}
 private GatewayOnlineConfig(){}
}
