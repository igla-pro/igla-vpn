package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class AlwaysOnPolicyTest {
 @Test public void onlyPreparedSystemStart(){
  assertTrue(AlwaysOnPolicy.systemStart("android.net.VpnService",true,true,true));
   assertTrue(AlwaysOnPolicy.systemStart("android.net.VpnService",true,false,true));
   assertFalse(AlwaysOnPolicy.systemStart("android.net.VpnService",true,false,false));
   assertFalse(AlwaysOnPolicy.systemStart("android.net.VpnService",false,false,true));
   assertFalse(AlwaysOnPolicy.systemStart("pro.igla.vpn.CONNECT",true,false,true));
  assertTrue(AlwaysOnPolicy.systemStart(null,true,true,true));
  assertFalse(AlwaysOnPolicy.systemStart(null,true,false,true));
  assertFalse(AlwaysOnPolicy.systemStart(null,true,true,false));
  assertFalse(AlwaysOnPolicy.systemStart(null,false,true,true));
  assertFalse(AlwaysOnPolicy.systemStart("pro.igla.vpn.DISCONNECT",true,true,true));
 }
 @Test public void onlyAuthorizedStickyRestart(){
  assertTrue(AlwaysOnPolicy.systemStart(null,true,false,true,true));
  assertFalse(AlwaysOnPolicy.systemStart(null,true,false,false,true));
  assertFalse(AlwaysOnPolicy.systemStart(null,false,false,true,true));
  assertFalse(AlwaysOnPolicy.systemStart("pro.igla.vpn.DISCONNECT",true,false,true,true));
  assertFalse(AlwaysOnPolicy.systemStart(null,true,false,true,false));
 }
 @Test public void unbindGuardOnlyForApi35VerifiedSystemVpn(){
  assertTrue(AlwaysOnPolicy.needsApi35UnbindGuard(35,true,true));
  assertFalse(AlwaysOnPolicy.needsApi35UnbindGuard(34,true,true));
  assertFalse(AlwaysOnPolicy.needsApi35UnbindGuard(36,true,true));
  assertFalse(AlwaysOnPolicy.needsApi35UnbindGuard(35,false,true));
  assertFalse(AlwaysOnPolicy.needsApi35UnbindGuard(35,true,false));
 }
 @Test public void coldStartHasSeparateBudget(){
  assertEquals(10000L,AlwaysOnPolicy.preflightBudgetMs(10000L,false));
  assertEquals(30000L,AlwaysOnPolicy.preflightBudgetMs(10000L,true));
 }
 @Test public void bootstrapRetryBoundedAndAuthorized(){
  for(int i=1;i<=5;i++)assertEquals(1000L<<(i-1),AlwaysOnPolicy.bootstrapRetryMs(i,true,true,true,true));
  assertEquals(-1L,AlwaysOnPolicy.bootstrapRetryMs(6,true,true,true,true));
  assertEquals(-1L,AlwaysOnPolicy.bootstrapRetryMs(1,false,true,true,true));
  assertEquals(-1L,AlwaysOnPolicy.bootstrapRetryMs(1,true,false,true,true));
  assertEquals(-1L,AlwaysOnPolicy.bootstrapRetryMs(1,true,true,false,true));
  assertEquals(-1L,AlwaysOnPolicy.bootstrapRetryMs(1,true,true,true,false));
 }
 @Test public void noUnverifiedFallback(){
  assertEquals(-1,AlwaysOnPolicy.savedIndex(java.util.Collections.emptyList(),""));
  assertEquals(-1,AlwaysOnPolicy.savedIndex(java.util.Collections.emptyList(),"a".repeat(64)));
 }
}
