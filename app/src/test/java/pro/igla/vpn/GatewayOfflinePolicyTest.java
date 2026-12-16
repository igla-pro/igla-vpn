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
 @Test public void markerMustBeExactUnfragmentedUdp(){
  byte[] frame=GatewayFixturePacket.udp(new byte[6],new byte[]{10,0,0,2});
  byte[] ip=Arrays.copyOfRange(frame,14,frame.length);
  assertTrue(GatewayOfflinePolicy.matches(ip,ip.length));
  assertFalse(GatewayOfflinePolicy.matches(Arrays.copyOf(ip,ip.length+1),ip.length+1));
  ip[6]=0x20;assertFalse(GatewayOfflinePolicy.matches(ip,ip.length));
 }
}
