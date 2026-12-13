package pro.igla.vpn;

import org.junit.Test;
import static org.junit.Assert.*;

public class NetworkFlagsTest {
    @Test public void activeCellularInterfaceHasLinuxUpBit() {
        assertEquals(0x11, NetworkFlags.from(true, false, true, false));
    }

    @Test public void activeWifiInterfaceUsesLinuxMulticastBit() {
        assertEquals(0x1001, NetworkFlags.from(true, false, false, true));
    }

    @Test public void downInterfaceDoesNotPretendToBeUp() {
        assertEquals(0, NetworkFlags.from(false, false, false, false) & 1);
        assertEquals(0, NetworkFlags.from(false, true, true, true) & 1);
    }

    @Test public void nativeInterfaceFailureDoesNotBecomeGenericOutboundError() {
        assertEquals("libbox: нет активного сетевого интерфейса",
                Checks.classify("libbox: route connection: outbound: no available network interface"));
    }
}
