package pro.igla.vpn;
import org.junit.Test;import static org.junit.Assert.*;
public class IglaUiPolicyTest {
 @Test public void autoThemeBoundariesAndManualOverride(){
  assertEquals(IglaUiPolicy.AUTO,IglaUiPolicy.mode(null));assertEquals(IglaUiPolicy.AUTO,IglaUiPolicy.mode("unknown"));
  assertFalse(IglaUiPolicy.isLight("auto",0));assertFalse(IglaUiPolicy.isLight("auto",6));assertTrue(IglaUiPolicy.isLight("auto",7));assertTrue(IglaUiPolicy.isLight("auto",18));assertFalse(IglaUiPolicy.isLight("auto",19));assertFalse(IglaUiPolicy.isLight("auto",23));
  for(int h=0;h<24;h++){assertTrue(IglaUiPolicy.isLight("light",h));assertFalse(IglaUiPolicy.isLight("dark",h));}
 }
 @Test public void pages(){assertEquals(0,IglaUiPolicy.screen(-1));assertEquals(0,IglaUiPolicy.screen(9));assertEquals(1,IglaUiPolicy.screen(1));assertEquals(2,IglaUiPolicy.screen(2));}
 @Test public void trafficIsRealAndUnknownNotZero(){assertEquals("—",IglaUiPolicy.bytes(-1));assertEquals("0 Б",IglaUiPolicy.bytes(0));assertEquals("1.0 КиБ",IglaUiPolicy.bytes(1024));assertEquals("1.0 МиБ",IglaUiPolicy.bytes(1048576));assertEquals("1.00 ГиБ",IglaUiPolicy.bytes(1073741824L));}
}