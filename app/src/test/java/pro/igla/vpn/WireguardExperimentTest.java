package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import static org.junit.Assert.*;
public class WireguardExperimentTest {
 private static String key(int n){byte[] b=new byte[32];Arrays.fill(b,(byte)n);return Base64.getEncoder().encodeToString(b);}
 private static String base()throws Exception{return new JSONObject()
  .put("outbounds",new JSONArray().put(new JSONObject().put("type","socks").put("tag","proxy").put("server","10.0.2.2").put("server_port",1081)))
  .put("route",new JSONObject().put("rules",new JSONArray().put(new JSONObject().put("outbound","direct")))).toString();}
 @Test public void isolatedUserspaceAndPerPeerAllowedIps()throws Exception{
  JSONObject root=new JSONObject(new WireguardExperiment(key(1),key(2)).compile(base()));
  JSONObject ep=root.getJSONArray("endpoints").getJSONObject(0);
  assertFalse(ep.getBoolean("system"));assertEquals(51820,ep.getInt("listen_port"));
  JSONArray peers=ep.getJSONArray("peers");assertEquals(1,peers.length());
  assertEquals(key(2),peers.getJSONObject(0).getString("public_key"));
  assertEquals("10.77.0.2/32",peers.getJSONObject(0).getJSONArray("allowed_ips").getString(0));
  assertEquals("fd77:6967:6c61::2/128",peers.getJSONObject(0).getJSONArray("allowed_ips").getString(1));
  JSONArray rules=root.getJSONObject("route").getJSONArray("rules");
  assertEquals("proxy",rules.getJSONObject(0).getString("outbound"));
  assertEquals("reject",rules.getJSONObject(1).getString("action"));
  assertEquals(WireguardExperiment.TAG,rules.getJSONObject(1).getString("inbound"));
  assertEquals("direct",rules.getJSONObject(2).getString("outbound"));
  assertEquals("proxy",root.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).getString("detour"));
 }
 @Test public void peerReplacementAndInvalidInputs()throws Exception{
  String next=new WireguardExperiment(key(1),key(3)).compile(base());
  assertFalse(next.contains(key(2)));assertTrue(next.contains(key(3)));
  for(String bad:new String[]{"",key(0),"bad\nkey",key(2)+"x"})try{new WireguardExperiment(bad,key(3));fail();}catch(IllegalArgumentException expected){}
  try{new WireguardExperiment(key(1),key(2)).compile(base().replace("10.0.2.2","192.0.2.1"));fail();}catch(IllegalArgumentException expected){}
 }
}
