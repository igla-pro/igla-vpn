package pro.igla.vpn;
import org.junit.Test;import static org.junit.Assert.*;
public class GatewayProtectionPolicyTest {
 @Test public void modesAndInitialProof(){assertTrue(GatewayProtectionPolicy.valid(0));assertTrue(GatewayProtectionPolicy.valid(2));assertFalse(GatewayProtectionPolicy.valid(3));assertFalse(GatewayProtectionPolicy.failed(0,2,true));assertTrue(GatewayProtectionPolicy.failed(1,1,true));assertTrue(GatewayProtectionPolicy.failed(2,1,true));assertFalse(GatewayProtectionPolicy.verified("SAME_AS_OPERATOR"));assertFalse(GatewayProtectionPolicy.verified("PROBE_FAILED"));}
 @Test public void consecutiveFailuresAndRecovery(){int n=GatewayProtectionPolicy.nextFailures(0,"PROBE_FAILED");assertFalse(GatewayProtectionPolicy.failed(1,n,false));n=GatewayProtectionPolicy.nextFailures(n,"SAME_AS_OPERATOR");assertTrue(GatewayProtectionPolicy.failed(1,n,false));assertEquals(0,GatewayProtectionPolicy.nextFailures(n,"DISTINCT_VPN_IP"));}
 @Test public void retryBound(){assertFalse(GatewayProtectionPolicy.retry(1,0,false));assertTrue(GatewayProtectionPolicy.retry(2,0,false));assertTrue(GatewayProtectionPolicy.retry(2,1,false));assertFalse(GatewayProtectionPolicy.retry(2,2,false));assertFalse(GatewayProtectionPolicy.retry(2,0,true));}
 @Test public void noIndependentProof(){assertEquals("NO_INDEPENDENT_ENFORCEMENT_BACKEND",GatewayLivePolicy.currentBlocker());}
}
