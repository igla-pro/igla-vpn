package pro.igla.vpn;
import java.io.*;
import java.net.*;
import java.util.*;
import org.json.*;

/** Private authenticated inlet, routed to the selected core outbound before
 * every TUN/direct/DNS rule. No ordinary-network destination socket. */
final class ShareUpstream {
 static final String TAG="lan-share-private";
 final int port;final String user=UUID.randomUUID().toString(),password=UUID.randomUUID().toString();
 ShareUpstream()throws IOException{
  try(ServerSocket s=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=s.getLocalPort();}
 }
 String configure(String config,boolean xray)throws JSONException{
  JSONObject root=new JSONObject(config);JSONArray out=root.getJSONArray("outbounds");
  boolean proxy=false;for(int i=0;i<out.length();i++)if("proxy".equals(out.getJSONObject(i).optString("tag")))proxy=true;
  if(!proxy)throw new JSONException("Missing proxy outbound");
  JSONArray in=root.getJSONArray("inbounds");
  JSONObject route;
  if(xray){
   in.put(new JSONObject().put("tag",TAG).put("listen","127.0.0.1").put("port",port).put("protocol","http")
    .put("settings",new JSONObject().put("allowTransparent",false).put("accounts",new JSONArray().put(new JSONObject().put("user",user).put("pass",password)))));
   route=root.optJSONObject("routing");if(route==null){route=new JSONObject();root.put("routing",route);}
  }else{
   in.put(new JSONObject().put("tag",TAG).put("type","http").put("listen","127.0.0.1").put("listen_port",port)
    .put("users",new JSONArray().put(new JSONObject().put("username",user).put("password",password))));
   route=root.getJSONObject("route");
  }
  JSONArray old=route.optJSONArray("rules"),rules=new JSONArray();
  rules.put(xray?new JSONObject().put("type","field").put("inboundTag",new JSONArray().put(TAG)).put("outboundTag","proxy"):
   new JSONObject().put("inbound",TAG).put("action","route").put("outbound","proxy"));
  if(old!=null)for(int i=0;i<old.length();i++)rules.put(old.get(i));
  route.put("rules",rules);return root.toString();
 }
 void connect(Socket s,String authority)throws IOException{
  s.connect(new InetSocketAddress("127.0.0.1",port),5000);s.setSoTimeout(10000);
  ShareProtocol.write(s.getOutputStream(),"CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\nProxy-Authorization: Basic "+ShareProtocol.basic(user,password)+"\r\n\r\n");
  String response=ShareProtocol.header(s.getInputStream()).split("\r\n",2)[0];
  if(!response.matches("HTTP/1\\.[01] 200(?: .*)?"))throw new IOException("Private proxy rejected");
 }
}
