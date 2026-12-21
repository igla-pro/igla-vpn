package pro.igla.vpn;

import org.junit.Test;
import static org.junit.Assert.*;

public class LatencyPresentationTest {
    @Test public void combinedFailureHasNoModePrefix(){
        ScanPolicy.Result failed=new ScanPolicy.Result(ScanPolicy.Verdict.FAILED,-1,-1,"VPN + ByeDPI · TLS",true);
        assertEquals("Нет соединения",ScanPolicy.displayError(failed));
    }
    @Test public void errorsSeparateFromSuccessfulMetrics(){
        assertEquals("",ScanPolicy.displayError(new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,100,20,"VPN + ByeDPI")));
        assertEquals("Высокий HTTPS-пинг",ScanPolicy.displayError(ScanPolicy.ping(4000,3000)));
        assertEquals("Тайм-аут HTTPS",ScanPolicy.displayError(ScanPolicy.timeout(-1,"HTTPS")));
        assertEquals("Тайм-аут измерения скорости",ScanPolicy.displayError(ScanPolicy.timeout(100,"скорость")));
    }
    @Test public void incompleteChecksAreNotFalseSuccess(){
        assertEquals("Связь не подтверждена",ScanPolicy.displayError(new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"VPN + ByeDPI")));
        assertEquals("Скорость не измерена",ScanPolicy.displayError(ScanPolicy.speed(120,-1,5,"VPN")));
    }
}
