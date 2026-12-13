package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class TunTrafficTest {
    @Test public void usesDecimalMegabitsPerSecond() {
        assertEquals(8.0, TunTraffic.mbps(1000000, 1000), 0.00001);
        assertEquals(0.8, TunTraffic.mbps(100000, 1000), 0.00001);
    }
    @Test(expected=IllegalArgumentException.class) public void zeroTimeRejected() {
        TunTraffic.mbps(1000, 0);
    }
    @Test public void tunFailureIsNotGeneric() {
        assertEquals("TUN: VPN-сеть недоступна или изменилась", Checks.classify("TUN default network unavailable"));
    }
}
