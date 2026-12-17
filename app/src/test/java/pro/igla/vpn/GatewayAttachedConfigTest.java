package pro.igla.vpn;
import org.json.*;import org.junit.Test;import static org.junit.Assert.*;
public class GatewayAttachedConfigTest {
 private static final String U="01234567-89ab-cdef-0123-456789abcdef",P="fedcba98-7654-3210-fedc-ba9876543210";
 @Test public void bridgeOnlyLocalActiveCore()throws Exception{
  JSONObject root=new JSONObject(GatewayAttachedConfig.create(12345,U,P,1400,true));
  JSONArray out=root.getJSONArray("outbounds");assertEquals(2,out.length());assertEquals("blackhole",out.getJSONObject(0).getString("protocol"));
  JSONObject server=out.getJSONObject(1).getJSONObject("settings").getJSONArray("servers").getJSONObject(0);
  assertEquals("127.0.0.1",server.getString("address"));assertEquals(12345,server.getInt("port"));assertEquals("socks",out.getJSONObject(1).getString("protocol"));
  assertEquals(1400,root.getJSONArray("inbounds").getJSONObject(0).getJSONObject("settings").getInt("mtu"));
  assertEquals("tcp,udp",root.getJSONObject("routing").getJSONArray("rules").getJSONObject(0).getString("network"));
  assertFalse(root.toString().contains("freedom"));
 }
 @Test public void udpDisabledStillAllowsDns()throws Exception{
  JSONArray rules=new JSONObject(GatewayAttachedConfig.create(12345,U,P,1500,false)).getJSONObject("routing").getJSONArray("rules");
  assertEquals("53",rules.getJSONObject(0).getString("port"));assertEquals("udp",rules.getJSONObject(0).getString("network"));assertEquals("tcp",rules.getJSONObject(1).getString("network"));
 }
 @Test public void activeRulesAreInheritedWithoutChangingLegacyInlets()throws Exception{
  for(boolean xray:new boolean[]{true,false}){
   ShareUpstream s=new ShareUpstream();JSONObject base=new JSONObject().put("inbounds",new JSONArray().put(new JSONObject().put("tag","tun"))).put("outbounds",new JSONArray().put(new JSONObject().put("tag","proxy")));
   String field=xray?"inboundTag":"inbound",route=xray?"routing":"route";
   base.put(route,new JSONObject().put("rules",new JSONArray().put(new JSONObject().put(field,xray?new JSONArray().put("tun"):"tun").put(xray?"outboundTag":"outbound","block").put("port",53))));
   JSONObject actual=new JSONObject(s.configure(base.toString(),xray));JSONArray rules=actual.getJSONObject(route).getJSONArray("rules");
   assertEquals("block",rules.getJSONObject(2).getString(xray?"outboundTag":"outbound"));
   JSONArray inherited=rules.getJSONObject(2).getJSONArray(field);assertEquals("tun",inherited.getString(0));assertEquals(ShareUpstream.GATEWAY_TAG,inherited.getString(1));
   JSONArray in=actual.getJSONArray("inbounds");assertEquals(4,in.length());assertEquals(ShareUpstream.GATEWAY_TAG,in.getJSONObject(3).getString("tag"));assertEquals(s.gatewayPort,in.getJSONObject(3).getInt(xray?"port":"listen_port"));assertNotEquals(s.udpPort,s.gatewayPort);
  }
 }
}
