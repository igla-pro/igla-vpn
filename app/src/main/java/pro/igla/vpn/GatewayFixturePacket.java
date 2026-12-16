package pro.igla.vpn;

import java.nio.ByteBuffer;
import java.util.Arrays;

/** Fixed synthetic Ethernet/IPv4/UDP fixture, RFC5737 destination; never a general packet generator. */
final class GatewayFixturePacket {
 private static final byte[] DEST={(byte)198,51,100,42};
 private static final byte[] MARKER={73,71,76,65,45,81,65,45,85,68,80};
 static byte[] udp(byte[] routerMac,byte[] source){
  if(routerMac.length!=6||source.length!=4)throw new IllegalArgumentException("fixture addresses");
  ByteBuffer b=ByteBuffer.allocate(14+20+8+MARKER.length);
  b.put(routerMac).put(new byte[]{2,73,71,76,65,1}).putShort((short)0x0800);
  b.put((byte)0x45).put((byte)0).putShort((short)(20+8+MARKER.length)).putShort((short)1).putShort((short)0).put((byte)64).put((byte)17).putShort((short)0).put(source).put(DEST);
  b.putShort((short)41412).putShort((short)41413).putShort((short)(8+MARKER.length)).putShort((short)0).put(MARKER);
  b.putShort(24,(short)checksum(b.array(),14,20));return b.array();
 }
 static int checksum(byte[] p,int off,int len){int sum=0;for(int i=off;i<off+len;i+=2)sum+=(p[i]&255)<<8|(p[i+1]&255);while((sum>>>16)!=0)sum=(sum&65535)+(sum>>>16);return (~sum)&65535;}
 static boolean matches(byte[] p,int n){
  if(n<28+MARKER.length||n>p.length||(p[0]>>>4&15)!=4||(p[9]&255)!=17)return false;
  int h=(p[0]&15)*4;if(h<20||n<h+8+MARKER.length)return false;
  if(!Arrays.equals(Arrays.copyOfRange(p,16,20),DEST))return false;
  if((((p[h+2]&255)<<8)|(p[h+3]&255))!=41413)return false;
  return Arrays.equals(Arrays.copyOfRange(p,h+8,h+8+MARKER.length),MARKER);
 }
 private GatewayFixturePacket(){}
}
