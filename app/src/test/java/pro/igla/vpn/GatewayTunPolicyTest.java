package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class GatewayTunPolicyTest {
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
