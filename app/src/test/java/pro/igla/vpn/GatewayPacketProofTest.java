package pro.igla.vpn;

import org.junit.Test;
import static org.junit.Assert.*;

public class GatewayPacketProofTest {
 @Test public void replyIsValidIpv4Udp(){
  byte[] t={1,2,3,4};byte[] p=GatewayPacketProof.reply(40000,t);
  assertEquals(32,p.length);assertEquals(0,GatewayPacketProof.checksum(p,20));
  assertEquals(49153,GatewayPacketProof.u16(p,20));assertEquals(40000,GatewayPacketProof.u16(p,22));
  assertArrayEquals(t,java.util.Arrays.copyOfRange(p,28,p.length));
 }
 @Test public void onlyExactOutboundMatches(){
  byte[] t={4,5,6};byte[] p=GatewayPacketProof.reply(40000,t);
  System.arraycopy(GatewayPacketProof.LOCAL,0,p,12,4);System.arraycopy(GatewayPacketProof.PEER,0,p,16,4);
  GatewayPacketProof.put(p,20,40000);GatewayPacketProof.put(p,22,GatewayPacketProof.PORT);
  assertTrue(GatewayPacketProof.matches(p,p.length,40000,t));
  assertFalse(GatewayPacketProof.matches(p,p.length-1,40000,t));
  assertFalse(GatewayPacketProof.matches(p,p.length,40001,t));
  p[28]^=1;assertFalse(GatewayPacketProof.matches(p,p.length,40000,t));
 }
 @Test public void gateRequiresBothDirectionsAndCleanup(){
  assertEquals("PASS_ISOLATED_UDP",GatewayPacketProof.verdict(true,true,true,true,true));
  assertEquals("FAIL_PACKET",GatewayPacketProof.verdict(true,false,true,true,true));
  assertEquals("FAIL_ISOLATION",GatewayPacketProof.verdict(true,true,true,false,true));
  assertEquals("FAIL_CLEANUP",GatewayPacketProof.verdict(true,true,true,true,false));
 }
}
