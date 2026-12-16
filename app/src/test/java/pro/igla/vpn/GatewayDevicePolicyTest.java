package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class GatewayDevicePolicyTest {
 @Test public void explicitDeviceBuildOnly(){
  assertTrue(GatewayCoreQaPolicy.permitsDevice(true,true,true,false,35));
  assertFalse(GatewayCoreQaPolicy.permitsDevice(false,true,true,false,35));
  assertFalse(GatewayCoreQaPolicy.permitsDevice(true,false,true,false,35));
  assertFalse(GatewayCoreQaPolicy.permitsDevice(true,true,false,false,35));
  assertFalse(GatewayCoreQaPolicy.permitsDevice(true,true,true,true,35));
  assertFalse(GatewayCoreQaPolicy.permitsDevice(true,true,true,false,34));
 }
 @Test public void observationAloneCannotRelease(){
  assertEquals("UPSTREAM_CONTROL_UNVERIFIED",GatewayReleasePolicy.blocker(true,false,true,true,false,false,false,true));
  assertEquals("UPSTREAM_SELECTION_UNVERIFIED",GatewayReleasePolicy.blocker(true,true,true,true,false,false,false,true));
  assertEquals("DATAPATH_UNVERIFIED",GatewayReleasePolicy.blocker(true,true,true,true,true,false,false,true));
 }
}
