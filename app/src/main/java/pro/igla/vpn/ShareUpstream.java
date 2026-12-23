package pro.igla.vpn;
import java.io.*;
import java.net.*;
import java.util.*;
import org.json.*;

/** Private authenticated inlet, routed to the selected core outbound before
 * every TUN/direct/DNS rule. No ordinary-network destination socket. */
final class ShareUpstream {
 static final String TAG="lan-share-private",UDP_TAG="lan-share-udp-private",GATEWAY_TAG="gateway-transparent-private";
 final int port,udpPort,gatewayPort;final String user=UUID.randomUUID().toString(),password=UUID.randomUUID().toString();
 ShareUpstream()throws IOException{
  try(ServerSocket s=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"));
      ServerSocket u=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"));
      ServerSocket g=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=s.getLocalPort();udpPort=u.getLocalPort();gatewayPort=g.getLocalPort();}
 }
 String configure(String config,boolean xray)throws JSONException{
  JSONObject root=new JSONObject(config);JSONArray out=root.getJSONArray("outbounds");
  boolean proxy=false;for(int i=0;i<out.length();i++)if("proxy".equals(out.getJSONObject(i).optString("tag")))proxy=true;
  JSONArray endpoints=root.optJSONArray("endpoints");if(endpoints!=null)for(int i=0;i<endpoints.length();i++)if("proxy".equals(endpoints.getJSONObject(i).optString("tag")))proxy=true;
  if(!proxy)throw new JSONException("Missing proxy outbound");
  JSONArray in=root.getJSONArray("inbounds");
  JSONObject route;
  if(xray){
   in.put(new JSONObject().put("tag",TAG).put("listen","127.0.0.1").put("port",port).put("protocol","http")
    .put("settings",new JSONObject().put("allowTransparent",false).put("accounts",new JSONArray().put(new JSONObject().put("user",user).put("pass",password)))));
   in.put(new JSONObject().put("tag",UDP_TAG).put("listen","127.0.0.1").put("port",udpPort).put("protocol","socks")
    .put("settings",new JSONObject().put("auth","password").put("udp",true).put("ip","127.0.0.1")
     .put("accounts",new JSONArray().put(new JSONObject().put("user",user).put("pass",password)))));
   route=root.optJSONObject("routing");if(route==null){route=new JSONObject();root.put("routing",route);}
  }else{
   in.put(new JSONObject().put("tag",TAG).put("type","http").put("listen","127.0.0.1").put("listen_port",port)
    .put("users",new JSONArray().put(new JSONObject().put("username",user).put("password",password))));
   in.put(new JSONObject().put("tag",UDP_TAG).put("type","socks").put("listen","127.0.0.1").put("listen_port",udpPort)
    .put("users",new JSONArray().put(new JSONObject().put("username",user).put("password",password))));
   route=root.getJSONObject("route");
  }
  JSONArray old=route.optJSONArray("rules"),rules=new JSONArray();
  rules.put(xray?new JSONObject().put("type","field").put("inboundTag",new JSONArray().put(TAG)).put("outboundTag","proxy"):
   new JSONObject().put("inbound",TAG).put("action","route").put("outbound","proxy"));
  rules.put(xray?new JSONObject().put("type","field").put("inboundTag",new JSONArray().put(UDP_TAG)).put("outboundTag","proxy"):
   new JSONObject().put("inbound",UDP_TAG).put("action","route").put("outbound","proxy"));
  // A separate authenticated loopback inlet follows the live TUN rules, not the legacy proxy-only rules.
  JSONObject gateway=new JSONObject(in.getJSONObject(in.length()-1).toString()).put("tag",GATEWAY_TAG).put(xray?"port":"listen_port",gatewayPort);
  if(xray){JSONObject sniff=in.getJSONObject(0).optJSONObject("sniffing");if(sniff!=null)gateway.put("sniffing",new JSONObject(sniff.toString()));}
  in.put(gateway);
  if(old!=null)for(int i=0;i<old.length();i++){
   JSONObject rule=old.getJSONObject(i);
   // App identities are meaningful only on the local TUN, not the
   // authenticated SOCKS gateway (whose users are not Android packages).
   if(xray&&rule.has("user")){rules.put(rule);continue;}
   String field=xray?"inboundTag":"inbound";Object match=rule.opt(field);
   if(match instanceof String&&"tun".equals(match))rule.put(field,new JSONArray().put("tun").put(GATEWAY_TAG));
   else if(match instanceof JSONArray){JSONArray tags=(JSONArray)match;boolean tun=false;for(int j=0;j<tags.length();j++)if("tun".equals(tags.optString(j)))tun=true;if(tun)tags.put(GATEWAY_TAG);}
   rules.put(rule);
  }
  // Xray IPIfNonMatch intentionally has no unconditional route: preserve its second DNS pass.
  if(!xray||!"IPIfNonMatch".equals(route.optString("domainStrategy")))
   rules.put(xray?new JSONObject().put("type","field").put("inboundTag",new JSONArray().put(GATEWAY_TAG)).put("outboundTag","proxy"):new JSONObject().put("inbound",GATEWAY_TAG).put("action","route").put("outbound","proxy"));
  route.put("rules",rules);return root.toString();
 }
 InetSocketAddress associate(Socket s)throws IOException{
  InetAddress loop=InetAddress.getByName("127.0.0.1");
  s.connect(new InetSocketAddress(loop,udpPort),5000);s.setSoTimeout(10000);
  InputStream in=s.getInputStream();OutputStream out=s.getOutputStream();
  out.write(new byte[]{5,1,2});out.flush();
  if(!Arrays.equals(ShareProtocol.bytes(in,2),new byte[]{5,2}))throw new IOException("Private SOCKS authentication unavailable");
  byte[] u=user.getBytes(java.nio.charset.StandardCharsets.US_ASCII),p=password.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
  out.write(1);out.write(u.length);out.write(u);out.write(p.length);out.write(p);out.flush();
  if(!Arrays.equals(ShareProtocol.bytes(in,2),new byte[]{1,0}))throw new IOException("Private SOCKS auth rejected");
  out.write(new byte[]{5,3,0,1,0,0,0,0,0,0});out.flush();
  if(ShareProtocol.read(in)!=5||ShareProtocol.read(in)!=0||ShareProtocol.read(in)!=0)throw new IOException("Private UDP association rejected");
  int type=ShareProtocol.read(in);InetAddress addr;
  if(type==1)addr=InetAddress.getByAddress(ShareProtocol.bytes(in,4));
  else if(type==4)addr=InetAddress.getByAddress(ShareProtocol.bytes(in,16));
  else throw new IOException("Private UDP address type");
  int port=(ShareProtocol.read(in)<<8)|ShareProtocol.read(in);
  if(port==0||(!addr.isLoopbackAddress()&&!addr.isAnyLocalAddress()))throw new IOException("Non-loopback UDP relay rejected");
  return new InetSocketAddress(loop,port);
 }
 void connect(Socket s,String authority)throws IOException{
  s.connect(new InetSocketAddress("127.0.0.1",port),5000);s.setSoTimeout(10000);
  ShareProtocol.write(s.getOutputStream(),"CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\nProxy-Authorization: Basic "+ShareProtocol.basic(user,password)+"\r\n\r\n");
  String response=ShareProtocol.header(s.getInputStream()).split("\r\n",2)[0];
  if(!response.matches("HTTP/1\\.[01] 200(?: .*)?"))throw new IOException("Private proxy rejected");
 }
}
