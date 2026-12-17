package pro.igla.vpn;
import org.junit.Test;import static org.junit.Assert.*;
public class IglaUiPolicyTest {
 @Test public void pages(){assertEquals(0,IglaUiPolicy.screen(-1));assertEquals(0,IglaUiPolicy.screen(9));assertEquals(1,IglaUiPolicy.screen(1));assertEquals(2,IglaUiPolicy.screen(2));}
 @Test public void trafficIsRealAndUnknownNotZero(){assertEquals("—",IglaUiPolicy.bytes(-1));assertEquals("0 Б",IglaUiPolicy.bytes(0));assertEquals("1.0 КиБ",IglaUiPolicy.bytes(1024));assertEquals("1.0 МиБ",IglaUiPolicy.bytes(1048576));assertEquals("1.00 ГиБ",IglaUiPolicy.bytes(1073741824L));}
}