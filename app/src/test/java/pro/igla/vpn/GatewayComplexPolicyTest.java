package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class GatewayComplexPolicyTest {
 private byte[] query(){return new byte[]{12,34,1,0,0,1,0,0,0,0,0,0,2,113,97,7,105,110,118,97,108,105,100,0,0,1,0,1};}
 @Test public void fixedDnsResponse()throws Exception{byte[] q=query(),r=GatewayComplexPolicy.dns(q);assertEquals(q.length+16,r.length);assertEquals(12,r[0]);assertEquals(34,r[1]);assertEquals(1,r[7]);assertArrayEquals(new byte[]{(byte)192,0,2,42},java.util.Arrays.copyOfRange(r,r.length-4,r.length));}
 @Test public void rejectsOtherQuestions()throws Exception{byte[] q=query();q[13]=98;try{GatewayComplexPolicy.dns(q);fail("unexpected DNS accepted");}catch(java.io.IOException expected){}}
 @Test public void requiresAllServerAndClientEvidence(){assertTrue(GatewayComplexPolicy.passed(255,511));for(int i=0;i<8;i++)assertFalse(GatewayComplexPolicy.passed(255^(1<<i),511));for(int i=0;i<9;i++)assertFalse(GatewayComplexPolicy.passed(255,511^(1<<i)));assertFalse(GatewayComplexPolicy.passed(255,1023));}
}
