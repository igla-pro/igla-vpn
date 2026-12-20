package pro.igla.vpn;

import org.junit.Test;
import java.util.Arrays;
import java.util.Collections;
import static org.junit.Assert.*;

public class ByeDpiStrategySelectorTest {
    @Test public void completeCoverageBeatsLatency() {
        ByeDpiStrategySelector.Result fast = new ByeDpiStrategySelector.Result("fast", 2, 3, 10);
        ByeDpiStrategySelector.Result full = new ByeDpiStrategySelector.Result("full", 3, 3, 200);
        assertEquals("full", ByeDpiStrategySelector.select(Arrays.asList(fast, full)).id);
    }
    @Test public void choosesFastestCompleteStrategy() {
        assertEquals("b", ByeDpiStrategySelector.select(Arrays.asList(
            new ByeDpiStrategySelector.Result("a", 3, 3, 200),
            new ByeDpiStrategySelector.Result("b", 3, 3, 100))).id);
    }
    @Test public void incompleteOrEmptyRequiresFallback() {
        assertNull(ByeDpiStrategySelector.select(Collections.singletonList(
            new ByeDpiStrategySelector.Result("a", 0, 3, 10))));
        assertNull(ByeDpiStrategySelector.select(Collections.emptyList()));
    }
}
