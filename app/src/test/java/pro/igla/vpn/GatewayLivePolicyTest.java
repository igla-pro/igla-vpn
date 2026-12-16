package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class GatewayLivePolicyTest {
 @Test public void capEffStrict(){assertEquals("no",GatewayLivePolicy.netAdmin("CapEff:\t0000000000000000\n"));assertEquals("yes",GatewayLivePolicy.netAdmin("CapEff:\t0000000000001000\n"));assertEquals("unknown",GatewayLivePolicy.netAdmin("CapPrm:\t1000\n"));assertEquals("unknown",GatewayLivePolicy.netAdmin("CapEff: 1000\nCapEff: 0\n"));assertEquals("unknown",GatewayLivePolicy.netAdmin("CapEff: broken"));}
 @Test public void exactOffloadRead(){assertEquals("enabled",GatewayLivePolicy.hardware("Offload HALs started\n"));assertEquals("disabled",GatewayLivePolicy.hardware("Offload HALs not started\n"));assertEquals("unknown",GatewayLivePolicy.hardware("Log:\nOffload HALs started\n"));assertEquals("unknown",GatewayLivePolicy.hardware("Offload HALs started\nOffload disabled\n"));assertEquals("enabled",GatewayLivePolicy.bpf("BPF offload enabled: true\n"));assertEquals("unknown",GatewayLivePolicy.bpf("BPF offload supported\n"));}
 @Test public void forwardPolicyIsNotEvidence(){assertEquals("DROP",GatewayLivePolicy.forwardPolicy("-P FORWARD DROP\n-A FORWARD -j ACCEPT\n"));assertEquals("unknown",GatewayLivePolicy.forwardPolicy("Permission denied\n"));assertEquals("NO_INDEPENDENT_ENFORCEMENT_BACKEND",GatewayLivePolicy.currentBlocker());}
 @Test public void allEvidenceRequired(){assertEquals("EVIDENCE_COMPLETE",GatewayLivePolicy.blocker(true,true,true,true,true,true,true,true));for(int i=0;i<8;i++){boolean[] a={true,true,true,true,true,true,true,true};a[i]=false;assertNotEquals("EVIDENCE_COMPLETE",GatewayLivePolicy.blocker(a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7]));}}
}
