package pro.igla.vpn;

import org.junit.Test;
import static org.junit.Assert.*;

public class ByeDpiScanTest {
    @Test public void resumeKeepsScanModeAndResultRoute() throws Exception {
        ScanCheckpoint c=new ScanCheckpoint("test",EngineManager.AUTO,2,3000,false,true,ScanTimeouts.DEFAULT,true);
        String id=new String(new char[64]).replace((char)0,'a'), normal=new String(new char[64]).replace((char)0,'b');
        c.record(id,ScanPolicy.speed(120,5,2,"Xray").safeCombined(),1);
        c.record(normal,ScanPolicy.speed(100,5,2,"sing-box"),1);
        ScanCheckpoint restored=ScanCheckpoint.parse(c.serialize());
        assertTrue(restored.byeDpi);
        assertTrue(restored.matches("test",EngineManager.AUTO,2,3000,false,true,ScanTimeouts.DEFAULT,true));
        assertFalse(restored.matches("test",EngineManager.AUTO,2,3000,false,true,ScanTimeouts.DEFAULT,false));
        assertTrue(restored.entry(id).result.byeDpiUsed());
        assertFalse(restored.entry(normal).result.byeDpiUsed());
    }
    @Test public void combinedFailurePrunesOnlyCompletedOrConfirmedProbe() {
        ScanPolicy.Result unavailable=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"core unavailable").safeCombined();
        assertTrue(ScanPolicy.ping(-1,3000).safeCombined().noConnection());
        assertTrue(ScanPolicy.ping(-1,3000).safeCombined().unsuitable());
        assertTrue(new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"TLS reset",true).safeCombined().unsuitable());
        assertEquals(ScanPolicy.Verdict.UNKNOWN,unavailable.verdict);
        assertFalse(unavailable.unsuitable());
        assertFalse(ScanPolicy.timeout(150,"скорость").safeCombined().unsuitable());
        assertTrue(ScanPolicy.speed(100,1,2,"Xray").safeCombined().unsuitable());
        assertTrue(ScanPolicy.speed(100,5,2,"Xray").safeCombined().byeDpiUsed());
    }
}
