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
        assertEquals(ScanPolicy.Verdict.UNKNOWN,ScanPolicy.speed(20,Double.NaN,2,"TUN").verdict);
    }
    @Test public void exportRoundTrip() {
        java.util.List<Profile> items=Subscription.decode("ss://aes-256-gcm:test@192.0.2.1:1234#one\nss://aes-256-gcm:test@192.0.2.2:4321#two");
        assertEquals(items.get(0).raw,Subscription.decode(ScanPolicy.serialize(items)).get(0).raw);
        assertEquals(items.get(1).raw,Subscription.decode(ScanPolicy.serialize(items)).get(1).raw);
    }
}
