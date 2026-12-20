package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import static org.junit.Assert.*;
public class ShareProtocolTest {
 private static InputStream input(String s){return new ByteArrayInputStream(s.getBytes(StandardCharsets.US_ASCII));}
 @Test public void httpAuthAndBoundedConnect()throws Exception{
  ByteArrayOutputStream out=new ByteArrayOutputStream();
  String a=ShareProtocol.basic("igla","pass");
  assertEquals("example.com:443",ShareProtocol.http(input("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic "+a+"\r\n\r\n"),out,"igla","pass"));
  try{ShareProtocol.http(input("CONNECT example.com:443 HTTP/1.1\r\n\r\n"),out,"igla","pass");fail();}catch(IOException expected){}
  assertTrue(out.toString("US-ASCII").contains("407"));
  try{ShareProtocol.http(input("GET http://example.com/ HTTP/1.1\r\nProxy-Authorization: Basic "+a+"\r\n\r\n"),out,"igla","pass");fail();}catch(IOException expected){}
  assertTrue(out.toString("US-ASCII").contains("405"));
  try{ShareProtocol.header(new ByteArrayInputStream(new byte[8193]));fail();}catch(IOException expected){}
 }
 @Test public void socksRequiresAuthAndRejectsUdp()throws Exception{
  ByteArrayOutputStream out=new ByteArrayOutputStream();
  byte[] auth={5,1,2,1,1,'u',1,'p',5,1,0,1,1,2,3,4,1,(byte)187};
  assertEquals("1.2.3.4:443",ShareProtocol.socks(new ByteArrayInputStream(auth),out,"u","p"));
  assertArrayEquals(new byte[]{5,2,1,0},out.toByteArray());
  auth[9]=3;out.reset();
  ByteArrayInputStream disabled=new ByteArrayInputStream(auth);
  try{ShareProtocol.socks(disabled,out,"u","p");fail();}catch(IOException expected){}
  assertEquals(0,disabled.available());
  assertArrayEquals(new byte[]{5,2,1,0,5,7,0,1,0,0,0,0,0,0},out.toByteArray());
  out.reset();try{ShareProtocol.socks(new ByteArrayInputStream(new byte[]{5,1,0}),out,"u","p");fail();}catch(IOException expected){}
  assertArrayEquals(new byte[]{5,(byte)255},out.toByteArray());
 }
 @Test public void disabledUdpConsumesFragmentedRequestAndReturnsFullReply()throws Exception{
  InetAddress loop=InetAddress.getByName("127.0.0.1");
  try(ServerSocket server=new ServerSocket(0,1,loop);Socket client=new Socket(loop,server.getLocalPort());Socket peer=server.accept()){
   client.setSoTimeout(3000);peer.setSoTimeout(3000);
   java.util.concurrent.FutureTask<Boolean> serverTask=new java.util.concurrent.FutureTask<>(()->{
    try{ShareProtocol.socks(peer.getInputStream(),peer.getOutputStream(),"u","p");return false;}
    catch(IOException expected){return "Unsupported SOCKS command".equals(expected.getMessage());}
    finally{peer.close();}
   });
   new Thread(serverTask).start();
   OutputStream o=client.getOutputStream();InputStream i=client.getInputStream();
   o.write(new byte[]{5,1,2});o.flush();assertArrayEquals(new byte[]{5,2},ShareProtocol.bytes(i,2));
   o.write(new byte[]{1,1,'u',1,'p'});o.flush();assertArrayEquals(new byte[]{1,0},ShareProtocol.bytes(i,2));
   o.write(new byte[]{5,3,0,1});o.flush();
   // Give the server time to process the first fragment. It must not reject before reading the rest.
   Thread.sleep(100);
   assertFalse(serverTask.isDone());
   o.write(new byte[]{0,0,0,0,0,0});o.flush();
   assertArrayEquals(new byte[]{5,7,0,1,0,0,0,0,0,0},ShareProtocol.bytes(i,10));
   assertTrue(serverTask.get(3,java.util.concurrent.TimeUnit.SECONDS));
  }
 }
 @Test public void targetAndLanValidation()throws Exception{
  assertEquals("[2001:db8::42]:80",ShareProtocol.parseAuthority("[2001:db8::42]:80"));
  for(String bad:new String[]{"localhost:80","x:0","x:65536","a@b:443","2001:db8::42:80","x:80\r\nHost: z"})
   try{ShareProtocol.parseAuthority(bad);fail(bad);}catch(IOException expected){}
  Inet4Address ip=(Inet4Address)InetAddress.getByName("192.168.43.1");
  ShareLan lan=new ShareLan("wlan0",ip,24);
  assertTrue(lan.contains(InetAddress.getByName("192.168.43.99")));assertFalse(lan.contains(InetAddress.getByName("192.168.44.1")));
  assertFalse(ShareLan.eligible("tun0",ip,24));assertFalse(ShareLan.eligible("wlan0",ip,8));
  assertFalse(ShareLan.eligible("eth0",InetAddress.getByName("8.8.8.8"),24));
 }
 @Test public void udpFramesAndClientConfiguration()throws Exception{
  byte[] data={0,0,0,1,1,2,3,4,0,53,42};
  assertTrue(ShareProtocol.validDatagram(data,data.length));data[2]=1;assertFalse(ShareProtocol.validDatagram(data,data.length));
  byte[] req={5,1,2,1,1,'u',1,'p',5,3,0,1,0,0,0,0,0,0};
  ShareProtocol.Request r=ShareProtocol.socksRequest(new ByteArrayInputStream(req),new ByteArrayOutputStream(),"u","p",true);
  assertEquals(3,r.command);assertEquals(0,r.port);
  String pac=ShareClientConfig.pac("192.168.43.1",10809);
  assertTrue(pac.contains("PROXY 192.168.43.1:10809"));assertFalse(pac.contains("DIRECT"));assertFalse(pac.contains("@"));
  assertEquals("socks5://192.168.43.1:10809",ShareClientConfig.endpoint("192.168.43.1",10809));
  try{ShareClientConfig.pac("192.168.43.1\";",10809);fail();}catch(IllegalArgumentException expected){}
 }
 @Test public void listenerRebindAfterServerActiveClose()throws Exception{
  InetAddress loop=InetAddress.getByName("127.0.0.1");
  int port;
  try(ServerSocket first=ShareGateway.bindListener(loop,0)){
   port=first.getLocalPort();
   try(ServerSocket duplicate=ShareGateway.bindListener(loop,port)){fail("Simultaneous duplicate listener");}
   catch(BindException expected){}
   try(Socket client=new Socket(loop,port);Socket accepted=first.accept()){
    accepted.shutdownOutput();assertEquals(-1,client.getInputStream().read());
    client.shutdownOutput();assertEquals(-1,accepted.getInputStream().read());
   }
  }
  try(ServerSocket second=ShareGateway.bindListener(loop,port);
      Socket client=new Socket(loop,port);Socket accepted=second.accept()){
   client.getOutputStream().write(42);client.getOutputStream().flush();assertEquals(42,accepted.getInputStream().read());
  }
 }
 @Test public void privateInletPrecedesDirectRule()throws Exception{
  ShareUpstream u=new ShareUpstream();
  for(boolean xray:new boolean[]{true,false}){
   String route=xray?"routing":"route";
   JSONObject base=new JSONObject().put("outbounds",new JSONArray().put(new JSONObject().put("tag","proxy")))
    .put("inbounds",new JSONArray()).put(route,new JSONObject().put("rules",new JSONArray().put(new JSONObject().put("outboundTag","direct"))));
   JSONObject configured=new JSONObject(u.configure(base.toString(),xray));
   assertEquals("127.0.0.1",configured.getJSONArray("inbounds").getJSONObject(0).getString("listen"));
   JSONArray rules=configured.getJSONObject(route).getJSONArray("rules");assertEquals(4,rules.length());
   assertEquals("proxy",rules.getJSONObject(0).getString(xray?"outboundTag":"outbound"));
   assertEquals("proxy",rules.getJSONObject(1).getString(xray?"outboundTag":"outbound"));
   assertEquals("direct",rules.getJSONObject(2).getString("outboundTag"));
    assertEquals("proxy",rules.getJSONObject(3).getString(xray?"outboundTag":"outbound"));
    String[] tags={ShareUpstream.TAG,ShareUpstream.UDP_TAG,ShareUpstream.GATEWAY_TAG};
    int[] positions={0,1,3};
    for(int i=0;i<tags.length;i++){
     JSONObject rule=rules.getJSONObject(positions[i]);
     assertEquals(tags[i],xray?rule.getJSONArray("inboundTag").getString(0):rule.getString("inbound"));
     JSONObject inlet=configured.getJSONArray("inbounds").getJSONObject(i);
     assertEquals(tags[i],inlet.getString("tag"));
     assertEquals("127.0.0.1",inlet.getString("listen"));
    }
   assertEquals("127.0.0.1",configured.getJSONArray("inbounds").getJSONObject(1).getString("listen"));
  }
 }
}
