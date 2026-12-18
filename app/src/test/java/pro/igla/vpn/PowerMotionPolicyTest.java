package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import static pro.igla.vpn.PowerMotionPolicy.Phase;
public class PowerMotionPolicyTest {
 @Test public void actualStates(){
  assertEquals(Phase.OFF,PowerMotionPolicy.phase("IDLE"));
  assertEquals(Phase.CONNECTING,PowerMotionPolicy.phase("PERMISSION"));
  assertEquals(Phase.CONNECTING,PowerMotionPolicy.phase("STARTING"));
  assertEquals(Phase.CONNECTING,PowerMotionPolicy.phase("SWITCHING"));
  assertEquals(Phase.ON,PowerMotionPolicy.phase("ACTIVE"));
  assertEquals(Phase.DISCONNECTING,PowerMotionPolicy.phase("STOPPING"));
  assertEquals(Phase.OFF,PowerMotionPolicy.phase("SCANNING"));
  assertEquals(Phase.OFF,PowerMotionPolicy.phase("IMPORTING"));
  assertTrue(PowerMotionPolicy.pending(Phase.CONNECTING));
  assertTrue(PowerMotionPolicy.pending(Phase.DISCONNECTING));
  assertFalse(PowerMotionPolicy.pending(Phase.ON));
  assertFalse(PowerMotionPolicy.pending(Phase.OFF));
 }
 @Test public void iconOnlyCentered(){
  float top=PowerMotionPolicy.iconTop(80,64);
  assertEquals(48,top,.01f);
  assertEquals(80,top+32,.01f);
  assertEquals(66,PowerMotionPolicy.iconTop(98,64),.01f);
 }
}
