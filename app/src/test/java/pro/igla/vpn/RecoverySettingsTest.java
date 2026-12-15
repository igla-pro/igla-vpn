package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.*;

public class RecoverySettingsTest {
    @Test public void disabledNeverRetries() {
        assertFalse(RecoverySettings.defaults().enabled);
        assertTrue(RecoverySettings.defaults().attempts(Collections.emptyList(),0).isEmpty());
    }
    @Test(expected=IllegalArgumentException.class) public void rejectsUnboundedRetry() {
        new RecoverySettings(true,"",4);
    }
}
