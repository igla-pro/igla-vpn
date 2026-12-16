package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.Arrays;
public class GatewayFixturePacketTest{
 @Test public void fixtureHasValidHeaderAndExactPayload(){
  byte[] frame=GatewayFixturePacket.udp(new byte[]{2,1,2,3,4,5},new byte[]{(byte)192,(byte)168,1,2});
  assertEquals(0,GatewayFixturePacket.checksum(frame,14,20));
  byte[] ip=Arrays.copyOfRange(frame,14,frame.length);
  assertTrue(GatewayFixturePacket.matches(ip,ip.length));
  ip[ip.length-1]^=1;assertFalse(GatewayFixturePacket.matches(ip,ip.length));
  assertFalse(GatewayFixturePacket.matches(ip,20));
 }
}
