package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.*;

public class BalanceSettingsTest {
    @Test public void rankOnlyGoodMeasuredServers() {
        Map<Integer,ScanPolicy.Result> r=new HashMap<>();
        r.put(0,new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,10,2,""));
        r.put(1,new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,20,9,""));
        r.put(2,new ScanPolicy.Result(ScanPolicy.Verdict.FAILED,1,100,""));
        r.put(3,new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,1,Double.NaN,""));
        r.put(4,new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,10,4,""));
        assertEquals(Arrays.asList(4,0),new BalanceSettings(BalanceSettings.Mode.LATENCY,2).plan(5,0,r));
        assertEquals(Arrays.asList(1,4,0),new BalanceSettings(BalanceSettings.Mode.SPEED,3).plan(5,0,r));
        assertEquals(Arrays.asList(4,0,1),new BalanceSettings(BalanceSettings.Mode.ROUND_ROBIN,5).plan(5,1,r));
        assertTrue(BalanceSettings.defaults().plan(2,0,Collections.emptyMap()).isEmpty());
    }
    @Test(expected=IllegalArgumentException.class) public void attemptsBounded(){
        new BalanceSettings(BalanceSettings.Mode.SPEED,6);
    }
}
