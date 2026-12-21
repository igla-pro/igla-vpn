package pro.igla.vpn;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
@RunWith(AndroidJUnit4.class)
public class LocalNativeTrafficInstrumentedTest {
    @Test public void xrayVlessPayload() throws Exception {
        LocalNativeTrafficAudit.exercise(InstrumentationRegistry.getInstrumentation().getTargetContext(),true,"vless","Xray CI");
    }
    @Test public void singBoxVlessPayload() throws Exception {
        LocalNativeTrafficAudit.exercise(InstrumentationRegistry.getInstrumentation().getTargetContext(),false,"vless","sing-box CI");
    }
}
