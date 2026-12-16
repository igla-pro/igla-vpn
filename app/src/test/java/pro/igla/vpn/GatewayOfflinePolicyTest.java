package pro.igla.vpn;
import org.junit.Test;
import java.util.Arrays;
import static org.junit.Assert.*;
public class GatewayOfflinePolicyTest {
 @Test public void allIsolationGatesRequired(){
  assertTrue(GatewayOfflinePolicy.eligible(true,true,true,true,true,true,true));
  for(int i=0;i<7;i++){boolean[] a={true,true,true,true,true,true,true};a[i]=false;assertFalse(GatewayOfflinePolicy.eligible(a[0],a[1],a[2],a[3],a[4],a[5],a[6]));}
 }
 @Test public void cleanupRequiresStopAndAcknowledgedReset(){
  assertTrue(GatewayOfflinePolicy.cleanup(true,true,true,true,true,true,true,true));
  for(int i=1;i<8;i++){boolean[] a={true,true,true,true,true,true,true,true};a[i]=false;assertFalse(GatewayOfflinePolicy.cleanup(a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7]));}
  assertTrue(GatewayOfflinePolicy.cleanup(false,false,false,true,true,true,true,true));
 }
 @Test public void noPhysicalDefaultRoute(){
  assertTrue(GatewaySystemSnapshot.offlineDefaults("default dev dummy0\nunreachable default table 99",null));
  assertFalse(GatewaySystemSnapshot.offlineDefaults("default via 10.0.0.1 dev ccmni1",null));
  assertFalse(GatewaySystemSnapshot.offlineDefaults("default dev wlan0",null));
  assertFalse(GatewaySystemSnapshot.offlineDefaults("default dev testtun1",null));
  assertTrue(GatewaySystemSnapshot.offlineDefaults("default dev testtun1","testtun1"));
  assertFalse(GatewaySystemSnapshot.offlineDefaults("default dev testtun1 nexthop dev wlan0","testtun1"));
 }
 @Test public void strictRadioSettings(){
  assertEquals("1",GatewayOfflinePolicy.binarySetting("1\n"));
  assertEquals("0",GatewayOfflinePolicy.binarySetting("0\r\n"));
  for(String s:new String[]{"null","","2","-1","false","true","1\n0","Permission denial","0\nerror"})
   assertEquals("UNVERIFIED",GatewayOfflinePolicy.binarySetting(s));
  assertEquals("UNVERIFIED",GatewayOfflinePolicy.binarySetting(null));
 }
 @Test public void localApExceptionRequiresEveryGuard(){
  assertTrue(GatewayOfflinePolicy.localAp(true,"ap0",true,true,false,false,0,0,0,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(false,"ap0",true,true,false,false,0,0,0,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"wlan0",true,true,false,false,0,0,0,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",false,true,false,false,0,0,0,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",true,false,false,false,0,0,0,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",true,true,true,false,0,0,0,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",true,true,false,true,0,0,0,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",true,true,false,false,1,0,0,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",true,true,false,false,0,1,0,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",true,true,false,false,0,0,1,1,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",true,true,false,false,0,0,0,0,true,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",true,true,false,false,0,0,0,1,false,true));
  assertFalse(GatewayOfflinePolicy.localAp(true,"ap0",true,true,false,false,0,0,0,1,true,false));
 }
 @Test public void localApPrefixesRejectBroadAndPublicRoutes()throws Exception{
  for(String ip:new String[]{"192.168.1.0","10.0.0.0","172.16.1.0","169.254.1.0"})
   assertTrue(GatewayOfflinePolicy.localPrefix(java.net.InetAddress.getByName(ip).getAddress(),24));
  assertTrue(GatewayOfflinePolicy.localPrefix(java.net.InetAddress.getByName("fe80::").getAddress(),64));
  assertTrue(GatewayOfflinePolicy.localPrefix(java.net.InetAddress.getByName("fd12::").getAddress(),64));
  for(String ip:new String[]{"8.8.8.8","192.169.0.0","172.32.0.0","0.0.0.0","198.51.100.42"})
   assertFalse(GatewayOfflinePolicy.localPrefix(java.net.InetAddress.getByName(ip).getAddress(),24));
  assertFalse(GatewayOfflinePolicy.localPrefix(java.net.InetAddress.getByName("192.168.0.0").getAddress(),8));
  assertFalse(GatewayOfflinePolicy.localPrefix(java.net.InetAddress.getByName("fe80::").getAddress(),0));
  assertFalse(GatewayOfflinePolicy.localPrefix(java.net.InetAddress.getByName("2001:db8::").getAddress(),64));
 }
 @Test public void echoRequiresSameNonceAndPort(){
  GatewayOfflineEcho e=new GatewayOfflineEcho();String n="0123456789abcdef0123456789abcdef";
  assertNull(e.receive("IGLA-QA-DONE:"+n,1234));assertFalse(e.done());
  assertNull(e.receive("IGLA-QA-UDP:bad",1234));
  String ack=e.receive("IGLA-QA-UDP:"+n,1234);assertNotNull(ack);assertTrue(ack.matches("IGLA-QA-ACK:"+n+":[0-9a-f]{32}"));String done=ack.replace("IGLA-QA-ACK:","IGLA-QA-DONE:");
  assertNull(e.receive(done,1235));assertFalse(e.done());
  assertNull(e.receive("IGLA-QA-DONE:"+n.replace('0','1'),1234));assertFalse(e.done());
  assertEquals(ack,e.receive("IGLA-QA-UDP:"+n,1234));
  assertNull(e.receive("IGLA-QA-DONE:"+n,1234));assertFalse(e.done());
  assertNull(e.receive(done,1234));assertTrue(e.done());
 }
 @Test public void xrayRequestChecksExactNonceAndLengths(){
  byte[] frame=GatewayFixturePacket.udp(new byte[6],new byte[]{10,0,0,2});
  byte[] ip=Arrays.copyOfRange(frame,14,14+72);
  byte[] payload="IGLA-QA-UDP:0123456789abcdef0123456789abcdef".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
  System.arraycopy(payload,0,ip,28,payload.length);ip[2]=0;ip[3]=72;ip[24]=0;ip[25]=52;
  assertTrue(GatewayOfflinePolicy.xrayRequest(ip,ip.length));
  assertFalse(GatewayOfflinePolicy.xrayRequest(ip,ip.length-1));
  ip[40]='G';assertFalse(GatewayOfflinePolicy.xrayRequest(ip,ip.length));ip[40]='0';
  ip[6]=0x20;assertFalse(GatewayOfflinePolicy.xrayRequest(ip,ip.length));ip[6]=0;
  ip[23]=0;assertFalse(GatewayOfflinePolicy.xrayRequest(ip,ip.length));
 }
 @Test public void markerMustBeExactUnfragmentedUdp(){
  byte[] frame=GatewayFixturePacket.udp(new byte[6],new byte[]{10,0,0,2});
  byte[] ip=Arrays.copyOfRange(frame,14,frame.length);
  assertTrue(GatewayOfflinePolicy.matches(ip,ip.length));
  assertFalse(GatewayOfflinePolicy.matches(Arrays.copyOf(ip,ip.length+1),ip.length+1));
  ip[6]=0x20;assertFalse(GatewayOfflinePolicy.matches(ip,ip.length));
 }
}
