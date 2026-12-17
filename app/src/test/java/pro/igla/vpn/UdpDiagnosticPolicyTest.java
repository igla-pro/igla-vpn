package pro.igla.vpn;
import org.junit.Test;import static org.junit.Assert.*;import java.nio.*;import java.util.*;
public class UdpDiagnosticPolicyTest {
 @Test public void turnChallenge(){
  byte[] id=new byte[12];id[0]=9;
  assertEquals(28,UdpDiagnosticPolicy.turnRequest(id).length);
  byte[] answer=ByteBuffer.allocate(28).putShort((short)0x0113).putShort((short)8).putInt(StunBinding.COOKIE).put(id).putShort((short)9).putShort((short)4).putShort((short)0).put((byte)4).put((byte)1).array();
  assertEquals(401,UdpDiagnosticPolicy.turnReply(answer,answer.length,id));assertEquals(0,UdpDiagnosticPolicy.turnReply(answer,27,id));assertEquals(0,UdpDiagnosticPolicy.turnReply(answer,28,new byte[12]));
 }
 @Test public void quicNegotiation(){
  byte[] d=new byte[8],s=new byte[8];d[0]=2;s[0]=3;
  assertEquals(1350,UdpDiagnosticPolicy.quicRequest(d,s,1350).length);
  byte[] response=ByteBuffer.allocate(27).put((byte)0xc0).putInt(0).put((byte)8).put(s).put((byte)8).put(d).putInt(1).array();
  assertTrue(UdpDiagnosticPolicy.quicReply(response,response.length,d,s));assertFalse(UdpDiagnosticPolicy.quicReply(response,26,d,s));assertFalse(UdpDiagnosticPolicy.quicReply(response,27,s,d));
 }
 @Test public void stats(){
  assertTrue(UdpDiagnosticPolicy.stats(4,Arrays.asList(10L,30L,20L)).contains("3/4"));
  assertTrue(UdpDiagnosticPolicy.stats(4,Arrays.asList(10L,30L,20L)).contains("10/20/30"));
  assertTrue(UdpDiagnosticPolicy.stats(4,Arrays.asList(10L,30L,20L)).contains("15 мс"));
  assertEquals("0/4 ответов",UdpDiagnosticPolicy.stats(4,Collections.emptyList()));
 }
}
