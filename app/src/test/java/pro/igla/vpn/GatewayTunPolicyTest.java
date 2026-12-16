package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class GatewayTunPolicyTest {
 @Test public void consecutiveProbesHaveIndependentShizukuSessionTags(){
  String tun=GatewayTunPolicy.newSessionTag(false);
  String net=GatewayTunPolicy.newSessionTag(true);
  assertTrue(tun.startsWith("gateway_tun_"));
  assertTrue(net.startsWith("gateway_network_"));
  assertNotEquals(tun,net);
  assertNotEquals(tun,GatewayTunPolicy.newSessionTag(false));
  assertNotEquals(net,GatewayTunPolicy.newSessionTag(true));
 }
 @Test public void parseFixedNetworkSessionReports(){
  String r="READY | UID=2000 | interface=testtun3 | network=151 | fd=true | present=true | registered=true";
  assertEquals("testtun3",GatewayTunPolicy.field(r,"interface"));
  assertTrue(GatewayTunPolicy.testInterface(GatewayTunPolicy.field(r,"interface")));
  assertFalse(GatewayTunPolicy.testInterface("wlan0"));
  assertFalse(GatewayTunPolicy.testInterface("testtun"));
  assertTrue(GatewayTunPolicy.fieldTrue(r,"registered"));
  assertFalse(GatewayTunPolicy.fieldTrue("CLEANUP | networkGone=false","networkGone"));
  assertFalse(GatewayTunPolicy.fieldTrue("error=fd=true","fd"));
 }
 @Test public void observerMustMatchActualShellUid(){
  assertTrue(GatewayTunPolicy.observerIdentity(2000,2000,"com.android.shell"));
  assertFalse(GatewayTunPolicy.observerIdentity(2000,10123,"com.android.shell"));
  assertFalse(GatewayTunPolicy.observerIdentity(10123,10123,"com.android.shell"));
  assertFalse(GatewayTunPolicy.observerIdentity(2000,2000,"pro.igla.vpn"));
 }
 @Test public void observationFailureIsNotEvidenceOfBrokenIsolation(){
  assertEquals("FAIL_OBSERVATION",GatewayTunPolicy.observedNetworkVerdict(true,true,true,false,false,true,true,true,true,true,true));
  assertEquals("FAIL_OBSERVATION",GatewayTunPolicy.observedNetworkVerdict(true,true,true,true,true,false,false,true,true,true,true));
  assertEquals("FAIL_ISOLATION",GatewayTunPolicy.observedNetworkVerdict(true,true,true,true,false,true,true,true,true,true,true));
  assertEquals("PASS",GatewayTunPolicy.observedNetworkVerdict(true,true,true,true,true,true,true,true,true,true,true));
  assertEquals("FAIL_CLEANUP",GatewayTunPolicy.observedNetworkVerdict(true,true,true,true,true,true,true,true,false,true,true));
 }
 @Test public void registrationNeedsObservedIsolationAndCleanup(){
  assertEquals("PASS",GatewayTunPolicy.networkVerdict(true,true,true,true,true,true,true,true,true));
  assertEquals("FAIL_CREATE",GatewayTunPolicy.networkVerdict(false,true,true,true,true,true,true,true,true));
  assertEquals("FAIL_REGISTRATION",GatewayTunPolicy.networkVerdict(true,true,false,true,true,true,true,true,true));
  assertEquals("FAIL_ISOLATION",GatewayTunPolicy.networkVerdict(true,true,true,false,true,true,true,true,true));
  assertEquals("FAIL_ISOLATION",GatewayTunPolicy.networkVerdict(true,true,true,true,false,true,true,true,true));
  assertEquals("FAIL_CLEANUP",GatewayTunPolicy.networkVerdict(true,true,true,true,true,false,true,true,true));
  assertEquals("FAIL_CLEANUP",GatewayTunPolicy.networkVerdict(true,true,true,true,true,true,false,true,true));
  assertEquals("FAIL_CLEANUP",GatewayTunPolicy.networkVerdict(true,true,true,true,true,true,true,true,false));
  assertEquals(20000,GatewayTunPolicy.timeoutMs(GatewayTunPolicy.Phase.NETWORK));
 }
 @Test public void knownManagerVersionIsNotTheApiVersion(){
  assertTrue(GatewayTunPolicy.transsionRegressionCandidate("13.6.0"));
  assertTrue(GatewayTunPolicy.transsionRegressionCandidate("13.6.0.r1086.2650830"));
  assertFalse(GatewayTunPolicy.transsionRegressionCandidate("13.5.4.r1049.0e53409"));
  assertFalse(GatewayTunPolicy.transsionRegressionCandidate("13"));
  assertFalse(GatewayTunPolicy.transsionRegressionCandidate(null));
 }
 @Test public void serviceDiscoveryFallsBackToConnectivityWhenStandaloneAbsent(){
  assertEquals("test_network",GatewayTunPolicy.discovery(true));
  assertEquals("connectivity/startOrGetTestNetworkService",GatewayTunPolicy.discovery(false));
 }
 @Test public void cancelledDirectCallNeverReportsPass(){
  assertEquals("PASS",GatewayTunPolicy.directVerdict(false,true,true,true,true));
  assertEquals("FAIL_CANCELLED | cleanup=PASS",GatewayTunPolicy.directVerdict(true,true,true,true,true));
  assertEquals("FAIL_CANCELLED | cleanup=FAIL_CLEANUP",GatewayTunPolicy.directVerdict(true,true,true,true,false));
  assertEquals("FAIL_CREATE",GatewayTunPolicy.directVerdict(false,false,false,false,false));
 }
 @Test public void startupAndCallsHaveSeparateTimeouts(){
  assertEquals(90000,GatewayTunPolicy.timeoutMs(GatewayTunPolicy.Phase.UPSTREAM_QA));
  assertEquals(45000,GatewayTunPolicy.timeoutMs(GatewayTunPolicy.Phase.BIND));
  assertEquals(10000,GatewayTunPolicy.timeoutMs(GatewayTunPolicy.Phase.HANDSHAKE));
  assertEquals(10000,GatewayTunPolicy.timeoutMs(GatewayTunPolicy.Phase.TUN));
  assertEquals("FAIL_TIMEOUT_BIND",GatewayTunPolicy.timeout(GatewayTunPolicy.Phase.BIND));
  assertEquals("FAIL_TIMEOUT_HANDSHAKE",GatewayTunPolicy.timeout(GatewayTunPolicy.Phase.HANDSHAKE));
  assertEquals("FAIL_TIMEOUT_TUN",GatewayTunPolicy.timeout(GatewayTunPolicy.Phase.TUN));
 }
 @Test public void requiresShellPermissionAndIdle(){
  assertTrue(GatewayTunPolicy.allowed(35,true,2000,true,true));
  assertFalse(GatewayTunPolicy.allowed(35,true,0,true,true));
  assertFalse(GatewayTunPolicy.allowed(35,false,2000,true,true));
  assertFalse(GatewayTunPolicy.allowed(35,true,2000,false,true));
  assertFalse(GatewayTunPolicy.allowed(35,true,2000,true,false));
  assertFalse(GatewayTunPolicy.allowed(29,true,2000,true,true));
 }
 @Test public void mustObserveDescriptorAndCleanup(){
  assertEquals("PASS",GatewayTunPolicy.verdict(true,true,true,true));
  assertEquals("FAIL_CREATE",GatewayTunPolicy.verdict(false,true,true,true));
  assertEquals("FAIL_CREATE",GatewayTunPolicy.verdict(true,false,true,true));
  assertEquals("FAIL_CLEANUP",GatewayTunPolicy.verdict(true,true,false,false));
  assertEquals("FAIL_CLEANUP",GatewayTunPolicy.verdict(true,true,true,false));
 }
}
