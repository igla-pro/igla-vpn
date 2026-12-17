package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import java.net.InetAddress;
import java.util.Arrays;
public class GatewayOnlineV6PacketTest {
 @Test public void nonceAndChecksum()throws Exception{
  byte[] src=InetAddress.getByName("2001:db8:15::1").getAddress(),dst=InetAddress.getByName("2606:4700:4700::1111").getAddress(),nonce=new byte[16];Arrays.fill(nonce,(byte)7);
  byte[] b=new byte[64];b[0]=0x60;b[6]=17;b[7]=64;GatewayOnlineV6Packet.put(b,4,24);System.arraycopy(src,0,b,8,16);System.arraycopy(dst,0,b,24,16);GatewayOnlineV6Packet.put(b,40,12345);GatewayOnlineV6Packet.put(b,42,53);GatewayOnlineV6Packet.put(b,44,24);System.arraycopy(nonce,0,b,48,16);
  byte[] r=GatewayOnlineV6Packet.reply(b,b.length,src,dst,12345,nonce);assertNotNull(r);assertArrayEquals(dst,Arrays.copyOfRange(r,8,24));assertArrayEquals(src,Arrays.copyOfRange(r,24,40));assertEquals(0,GatewayOnlineV6Packet.checksum(r,24));assertEquals(53,GatewayOnlineV6Packet.u16(r,40));assertEquals(12345,GatewayOnlineV6Packet.u16(r,42));assertEquals(7^0x5a,r[48]);b[48]=0;assertNull(GatewayOnlineV6Packet.reply(b,b.length,src,dst,12345,nonce));
 }
}
