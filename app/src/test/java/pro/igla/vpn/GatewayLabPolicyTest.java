package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import static pro.igla.vpn.GatewayLabPolicy.State.*;
public class GatewayLabPolicyTest {
 @Test public void authorizationButtonNeverSilentlyBlocked(){
  assertEquals(GatewayLabPolicy.Action.OPEN_MANAGER,GatewayLabPolicy.action(35,false,-1,false,false,false,false));
  assertEquals(GatewayLabPolicy.Action.OPEN_MANAGER,GatewayLabPolicy.action(35,true,12,false,false,false,false));
  assertEquals(GatewayLabPolicy.Action.REQUEST_PERMISSION,GatewayLabPolicy.action(35,true,13,false,false,false,false));
  assertEquals(GatewayLabPolicy.Action.OPEN_MANAGER,GatewayLabPolicy.action(35,true,13,false,true,false,false));
  assertEquals(GatewayLabPolicy.Action.REFRESH,GatewayLabPolicy.action(35,true,13,true,false,false,false));
  assertEquals(GatewayLabPolicy.Action.PENDING,GatewayLabPolicy.action(35,true,13,false,false,false,true));
  assertEquals(GatewayLabPolicy.Action.REFRESH,GatewayLabPolicy.action(35,true,13,false,false,true,false));
  assertEquals(GatewayLabPolicy.Action.UNSUPPORTED,GatewayLabPolicy.action(29,true,13,false,false,false,false));
 }
 @Test public void unsupportedAndMissingService(){
  assertEquals(UNSUPPORTED,GatewayLabPolicy.evaluate(29,true,13,true,2000,true,true,false));
  assertEquals(NOT_RUNNING,GatewayLabPolicy.evaluate(35,false,-1,false,-1,false,false,false));
  assertEquals(OLD_SERVER,GatewayLabPolicy.evaluate(35,true,12,true,2000,true,true,false));
 }
 @Test public void explicitPermissionAndShellOnly(){
  assertEquals(NEED_PERMISSION,GatewayLabPolicy.evaluate(35,true,13,false,2000,true,true,false));
  assertEquals(WRONG_UID,GatewayLabPolicy.evaluate(35,true,13,true,0,true,true,false));
  assertEquals(WRONG_UID,GatewayLabPolicy.evaluate(35,true,13,true,10001,true,true,false));
 }
 @Test public void bothPermissionsRequiredAndFailureNeverPasses(){
  assertEquals(MISSING_PRIVILEGES,GatewayLabPolicy.evaluate(35,true,13,true,2000,false,true,false));
  assertEquals(MISSING_PRIVILEGES,GatewayLabPolicy.evaluate(35,true,13,true,2000,true,false,false));
  assertEquals(CHECK_FAILED,GatewayLabPolicy.evaluate(35,true,13,true,2000,true,true,true));
  assertEquals(PREFLIGHT_OK,GatewayLabPolicy.evaluate(35,true,13,true,2000,true,true,false));
  assertEquals(PREFLIGHT_OK,GatewayLabPolicy.evaluate(32,true,13,true,2000,true,true,false));
 }
}
