package pro.igla.vpn;

import static org.junit.Assert.*;
import org.junit.Test;
public class RatMotionPolicyTest {
    @Test public void runningFollowsVisibleConnectionAndSearch(){
        assertTrue(RatMotionPolicy.running("STARTING",false,true));
        assertTrue(RatMotionPolicy.running("SWITCHING",false,true));
        assertTrue(RatMotionPolicy.running("SCANNING",false,true));
        assertTrue(RatMotionPolicy.running("ACTIVE",true,true));
        assertFalse(RatMotionPolicy.running("ACTIVE",false,true));
        assertFalse(RatMotionPolicy.running("IDLE",false,true));
        assertFalse(RatMotionPolicy.running("PERMISSION",false,true));
        assertFalse(RatMotionPolicy.running("SCANNING",true,false));
    }
    @Test public void fourPosesRepeatWithoutDrift(){
        assertEquals(0,RatMotionPolicy.frame(0));
        assertEquals(0,RatMotionPolicy.frame(99));
        assertEquals(1,RatMotionPolicy.frame(100));
        assertEquals(2,RatMotionPolicy.frame(200));
        assertEquals(3,RatMotionPolicy.frame(300));
        assertEquals(0,RatMotionPolicy.frame(400));
        assertEquals(1,RatMotionPolicy.frame(8500));
        assertEquals(0,RatMotionPolicy.frame(-1));
        assertEquals(0,RatMotionPolicy.bob(0));
        assertNotEquals(RatMotionPolicy.bob(1),RatMotionPolicy.bob(2));
    }
}
