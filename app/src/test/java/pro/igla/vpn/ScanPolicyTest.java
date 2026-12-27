package pro.igla.vpn;

import org.junit.Test;
import java.util.Arrays;
import static org.junit.Assert.*;

public class ScanPolicyTest {
    private ScanPolicy.Result r(ScanPolicy.Verdict v) { return new ScanPolicy.Result(v,10,1,""); }
    @Test public void slowNeedsTwoBadResults() {
        ScanPolicy.Result slow=ScanPolicy.speed(10,1.5,2,"TUN");
        assertEquals(ScanPolicy.Verdict.SLOW,slow.verdict);
        assertEquals(ScanPolicy.Verdict.GOOD,ScanPolicy.combine(slow,r(ScanPolicy.Verdict.GOOD)).verdict);
        assertEquals(ScanPolicy.Verdict.UNKNOWN,ScanPolicy.combine(slow,r(ScanPolicy.Verdict.UNKNOWN)).verdict);
        assertTrue(ScanPolicy.combine(slow,r(ScanPolicy.Verdict.FAILED)).bad());
    }
    @Test public void onlyConfirmedCompletedScanPrunes() {
        assertTrue(ScanPolicy.mayPrune(Arrays.asList(r(ScanPolicy.Verdict.FAILED),r(ScanPolicy.Verdict.SLOW)),2));
        assertFalse(ScanPolicy.mayPrune(Arrays.asList(r(ScanPolicy.Verdict.FAILED),r(ScanPolicy.Verdict.UNKNOWN)),2));
        assertFalse(ScanPolicy.mayPrune(Arrays.asList(r(ScanPolicy.Verdict.GOOD)),2));
        assertTrue(ScanPolicy.mayPrune(Arrays.asList(r(ScanPolicy.Verdict.GOOD),r(ScanPolicy.Verdict.FAILED)),2));
    }
    @Test public void pingGateSkipsDownloadForHighOrMissingLatency() {
        assertNull(ScanPolicy.ping(500,500));
        assertEquals(ScanPolicy.Verdict.HIGH_PING,ScanPolicy.ping(501,500).verdict);
        assertEquals(-1,ScanPolicy.ping(501,500).mbps,0);
        assertEquals(ScanPolicy.Verdict.FAILED,ScanPolicy.ping(-1,500).verdict);
        assertTrue(ScanPolicy.combine(ScanPolicy.ping(501,500),ScanPolicy.ping(700,500)).bad());
        assertEquals(ScanPolicy.Verdict.UNKNOWN,ScanPolicy.combine(ScanPolicy.ping(501,500),r(ScanPolicy.Verdict.UNKNOWN)).verdict);
    }
    @Test public void strictFilterOnlyRemovesCompletedUnsuitableResults() {
        assertTrue(r(ScanPolicy.Verdict.FAILED).unsuitable());
        assertTrue(r(ScanPolicy.Verdict.SLOW).unsuitable());
        assertFalse(r(ScanPolicy.Verdict.GOOD).unsuitable());
        assertFalse(r(ScanPolicy.Verdict.UNKNOWN).unsuitable());
        assertTrue(new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"network probe completed",true).unsuitable());
    }
    @Test public void thresholdAndUnknown() {
        assertEquals(ScanPolicy.Verdict.GOOD,ScanPolicy.speed(20,2,2,"TUN").verdict);
        ScanPolicy.Result unmeasured=ScanPolicy.speed(20,Double.NaN,2,"TUN");
        assertEquals(ScanPolicy.Verdict.GOOD,unmeasured.verdict);
        assertTrue(unmeasured.speedUnmeasured());
        assertFalse(unmeasured.unsuitable());
        assertEquals("",ScanPolicy.displayError(unmeasured));
    }
    @Test public void verifiedLatencyWithoutSpeedIsNeverPruned() {
        ScanPolicy.Result r=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,2400,-1,"timeout",true);
        assertFalse(ScanPolicy.timeout(2400,"скорость").unsuitable());
        assertTrue(r.speedUnmeasured());
        assertFalse(r.unsuitable());
        assertFalse(r.noConnection());
        assertNull(ScanPolicy.ping(2400,ScanPolicy.DEFAULT_MAX_PING_MS));
        assertEquals(3000,ScanPolicy.DEFAULT_MAX_PING_MS);
    }
    @Test public void retryBudgetIsBoundedAndShared() {
        assertEquals(15000,pro.igla.tunspeed.SpeedProbePolicy.BATCH_BUDGET_MS);
        assertEquals(21000,pro.igla.tunspeed.SpeedProbePolicy.batchBudget(7000));
        assertEquals(5,ScanTimeouts.DEFAULT.speed);
        assertEquals(7,ScanTimeouts.DEFAULT.https);
        assertEquals(5000,pro.igla.tunspeed.SpeedProbePolicy.BATCH_TARGET_MS);
        assertEquals(3,pro.igla.tunspeed.SpeedProbePolicy.attempts(4,true));
        assertEquals(4,pro.igla.tunspeed.SpeedProbePolicy.attempts(4,false));
        assertEquals(8000,pro.igla.tunspeed.SpeedProbePolicy.timeout(20000,8000));
        assertEquals(1500,pro.igla.tunspeed.SpeedProbePolicy.timeout(1500,8000));
    }
    @Test public void negativeTunRequiresIndependentConfirmation() {
        ScanPolicy.Result first=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"connection refused",true);
        assertTrue(ScanPolicy.needsTunConfirmation(first));
        ScanPolicy.Result recovered=ScanPolicy.speed(120,Double.NaN,2,"TUN");
        ScanPolicy.Result result=ScanPolicy.confirmTunFailure(first,recovered);
        assertTrue(result.speedUnmeasured());
        assertFalse(result.unsuitable());
        assertEquals(120,result.ms);
        assertFalse(ScanPolicy.needsTunConfirmation(result));
        ScanPolicy.Result good=ScanPolicy.speed(120,3,2,"TUN");
        assertSame(good,ScanPolicy.confirmTunFailure(first,good));
        ScanPolicy.Result local=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"TUN unavailable",false);
        assertFalse(ScanPolicy.confirmTunFailure(first,local).unsuitable());
        assertTrue(ScanPolicy.confirmTunFailure(first,first).unsuitable());
        assertFalse(ScanPolicy.needsTunConfirmation(local));
    }
    @Test public void exportRoundTrip() {
        java.util.List<Profile> items=Subscription.decode("ss://aes-256-gcm:test@192.0.2.1:1234#one\nss://aes-256-gcm:test@192.0.2.2:4321#two");
        assertEquals(items.get(0).raw,Subscription.decode(ScanPolicy.serialize(items)).get(0).raw);
        assertEquals(items.get(1).raw,Subscription.decode(ScanPolicy.serialize(items)).get(1).raw);
    }
}
