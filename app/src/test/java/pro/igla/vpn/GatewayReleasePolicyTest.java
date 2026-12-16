package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class GatewayReleasePolicyTest {
 @Test public void requiresEachIndependentGate(){
  assertEquals("UPSTREAM_CONTROL_UNVERIFIED",GatewayReleasePolicy.blocker(true,false,true,true,true,true,true,true));
  assertEquals("UPSTREAM_SELECTION_UNVERIFIED",GatewayReleasePolicy.blocker(true,true,true,true,false,true,true,true));
  assertEquals("DATAPATH_UNVERIFIED",GatewayReleasePolicy.blocker(true,true,true,true,true,false,true,true));
  assertEquals("FAIL_CLOSED_UNVERIFIED",GatewayReleasePolicy.blocker(true,true,true,true,true,true,false,true));
  assertEquals("EXTERNAL_CLIENT_UNVERIFIED",GatewayReleasePolicy.blocker(true,true,true,true,true,true,true,false));
  assertEquals("EVIDENCE_COMPLETE",GatewayReleasePolicy.blocker(true,true,true,true,true,true,true,true));
 }
 @Test public void setterAloneDoesNotAuthorizeGateway(){
  assertEquals("UPSTREAM_CONTROL_UNVERIFIED",GatewayReleasePolicy.blocker(true,false,false,false,false,false,false,false));
 }
}
