package pro.igla.vpn;

import org.junit.Test;
import static org.junit.Assert.*;

public class ScanByeDpiReuseTest {
    private boolean reuse(int port,boolean alive,Object current,String fingerprint,String strategy){
        return ScanByeDpiReuse.canReuse(port,alive,"networkA",current,"fpA",fingerprint,"Split|--split 1",strategy);
    }
    @Test public void reuseOnlyVerifiedLiveHopOnSameNetworkAndStrategy(){
        assertTrue(reuse(1080,true,new String("networkA"),"fpA","Split|--split 1"));
        assertFalse(reuse(0,true,"networkA","fpA","Split|--split 1"));
        assertFalse(reuse(1080,false,"networkA","fpA","Split|--split 1"));
        assertFalse(reuse(1080,true,"networkB","fpA","Split|--split 1"));
        assertFalse(reuse(1080,true,"networkA","fpB","Split|--split 1"));
        assertFalse(reuse(1080,true,"networkA","fpA","Disorder|--disorder 1"));
        assertFalse(reuse(1080,true,"networkA","fpA",""));
        assertFalse(ScanByeDpiReuse.canReuse(1080,true,"n","n","","","s","s"));
        assertFalse(ScanByeDpiReuse.canReuse(1080,true,"n","n","f","f","",""));
    }
}
