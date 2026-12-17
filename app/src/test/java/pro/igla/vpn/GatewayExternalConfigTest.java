package pro.igla.vpn;
import org.json.*;
import org.junit.Test;
import static org.junit.Assert.*;
public class GatewayExternalConfigTest {
 private static final Profile P=Profile.parse("vless://123e4567-e89b-12d3-a456-426614174000@192.0.2.99:443?encryption=none&security=tls&sni=example.com&type=tcp");
 @Test public void xrayExternalAllowlist()throws Exception{
  JSONObject c=new JSONObject(GatewayOnlineConfig.createExternal(P,false,"104.16.1.1",41601,40001));
  JSONArray o=c.getJSONArray("outbounds"),rules=c.getJSONObject("routing").getJSONArray("rules");
  assertEquals("blackhole",o.getJSONObject(0).getString("protocol"));assertEquals("proxy",o.getJSONObject(1).getString("tag"));assertEquals("127.0.0.1:40001",o.getJSONObject(2).getJSONObject("settings").getString("redirect"));
  assertEquals("198.51.100.42/32",rules.getJSONObject(0).getJSONArray("ip").getString(0));assertEquals("41601",rules.getJSONObject(0).getString("port"));
  assertEquals("104.16.1.1/32",rules.getJSONObject(1).getJSONArray("ip").getString(0));assertEquals("443",rules.getJSONObject(1).getString("port"));
  for(int i=2;i<rules.length();i++)assertEquals("1.1.1.1/32",rules.getJSONObject(i).getJSONArray("ip").getString(0));
  assertFalse(rules.toString().contains("2606:"));assertFalse(rules.toString().contains("0.0.0.0/0"));
 }
 @Test public void singExternalAllowlist()throws Exception{
  JSONObject c=new JSONObject(GatewayOnlineConfig.createExternal(P,true,"104.16.1.1",41701,40001));
  JSONArray rules=c.getJSONObject("route").getJSONArray("rules");
  assertEquals("192.0.2.2/24",c.getJSONArray("inbounds").getJSONObject(0).getJSONArray("address").getString(0));
  assertEquals("127.0.0.1",rules.getJSONObject(0).getString("override_address"));assertEquals(40001,rules.getJSONObject(0).getInt("override_port"));
  assertEquals("104.16.1.1/32",rules.getJSONObject(1).getJSONArray("ip_cidr").getString(0));
  assertEquals("reject",rules.getJSONObject(rules.length()-1).getString("action"));assertFalse(rules.toString().contains("2606:"));assertFalse(rules.toString().contains("0.0.0.0/0"));
 }
 @Test public void manualIpv4OnlyHasNoDirectClientOutbound()throws Exception{
  JSONObject x=new JSONObject(GatewayOnlineConfig.createManual(P,false)),s=new JSONObject(GatewayOnlineConfig.createManual(P,true));
  assertEquals(2,x.getJSONArray("outbounds").length());assertEquals("blackhole",x.getJSONArray("outbounds").getJSONObject(0).getString("protocol"));
  JSONArray xr=x.getJSONObject("routing").getJSONArray("rules"),sr=s.getJSONObject("route").getJSONArray("rules");
  assertEquals(2,xr.length());assertEquals(3,sr.length());assertEquals(1,s.getJSONArray("outbounds").length());
  for(int i=0;i<2;i++){assertEquals("0.0.0.0/0",xr.getJSONObject(i).getJSONArray("ip").getString(0));assertEquals("proxy",xr.getJSONObject(i).getString("outboundTag"));assertEquals("0.0.0.0/0",sr.getJSONObject(i).getJSONArray("ip_cidr").getString(0));assertEquals("proxy",sr.getJSONObject(i).getString("outbound"));}
  assertEquals("reject",sr.getJSONObject(2).getString("action"));assertEquals("NO_INDEPENDENT_ENFORCEMENT_BACKEND",GatewayLivePolicy.currentBlocker());
 }
 @Test public void manualProofNeverConfusesProbeFailureWithVpnProof(){
  assertEquals("DISTINCT_VPN_IP",GatewayExternalPolicy.manualProof("EXTERNAL_CORE_EGRESS | ip=38.121.43.102 | direct=46.133.50.213"));
  assertEquals("SAME_AS_OPERATOR",GatewayExternalPolicy.manualProof("EXTERNAL_CORE_EGRESS | ip=46.133.50.213 | direct=46.133.50.213"));
  assertEquals("PROBE_FAILED",GatewayExternalPolicy.manualProof("FAIL_EXTERNAL_CORE_PROBE | direct=46.133.50.213 | error=tls_handshake:SSLHandshakeException:CLOSED"));
  assertEquals("INVALID_IPV4",GatewayExternalPolicy.manualProof("EXTERNAL_CORE_EGRESS | ip=unknown | direct=46.133.50.213"));
  assertEquals("PHYSICAL_UPLINK_OR_APP_STATE",GatewayExternalPolicy.safeFailure(new SecurityException("Physical uplink or app state changed")));
  assertEquals("tls_handshake:SSLHandshakeException:CLOSED",GatewayExternalPolicy.safeFailure(new java.io.IOException("tls_handshake:SSLHandshakeException:CLOSED")));
  assertEquals("SecurityException",GatewayExternalPolicy.safeFailure(new SecurityException("private profile content")));
 }
 @Test public void rejectPrivateSpeedAndArbitraryPort()throws Exception{
  try{GatewayOnlineConfig.createExternal(P,false,"192.168.1.1",41601,40001);fail();}catch(SecurityException expected){}
  try{GatewayOnlineConfig.createExternal(P,true,"104.16.1.1",80,40001);fail();}catch(SecurityException expected){}
 }
}
