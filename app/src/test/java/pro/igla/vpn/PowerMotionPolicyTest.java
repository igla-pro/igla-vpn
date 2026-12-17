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
 @Test public void iconAndTextCentered(){
  float top=PowerMotionPolicy.iconTop(80,68,34,10,18);
  assertEquals(80+68*.04f,top+31,.01f);
  assertTrue(top>24);assertTrue(top+62<136);
 }
}
