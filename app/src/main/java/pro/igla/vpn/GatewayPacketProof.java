package pro.igla.vpn;

import java.util.Arrays;

/** Fixed IPv4 UDP diagnostic frame codec. No forwarding or arbitrary targets. */
final class GatewayPacketProof {
 static final byte[] LOCAL={(byte)203,0,113,1}, PEER={(byte)203,0,113,2};
 static final int PORT=49153;
 static int u16(byte[] b,int i){return ((b[i]&255)<<8)|(b[i+1]&255);}
 static void put(byte[] b,int i,int v){b[i]=(byte)(v>>>8);b[i+1]=(byte)v;}
 static int checksum(byte[] b,int n){
  long sum=0;for(int i=0;i<n;i+=2)sum+=((b[i]&255)<<8)|(i+1<n?(b[i+1]&255):0);
  while((sum>>>16)!=0)sum=(sum&65535)+(sum>>>16);
  return (int)(~sum)&65535;
 }
 static boolean matches(byte[] b,int n,int localPort,byte[] token){
  if(b==null||token==null||n<28||n>b.length||(b[0]&0xf0)!=0x40||(b[9]&255)!=17)return false;
  int h=(b[0]&15)*4,total=u16(b,2);
  if(h<20||h+8>n||total!=h+8+token.length||total>n||(u16(b,6)&0x3fff)!=0)return false;
  if(!Arrays.equals(LOCAL,Arrays.copyOfRange(b,12,16))||!Arrays.equals(PEER,Arrays.copyOfRange(b,16,20)))return false;
  return u16(b,h)==localPort&&u16(b,h+2)==PORT&&u16(b,h+4)==8+token.length&&Arrays.equals(token,Arrays.copyOfRange(b,h+8,total));
 }
 static byte[] reply(int localPort,byte[] token){
  if(localPort<1||localPort>65535||token==null||token.length>128)throw new IllegalArgumentException("diagnostic packet");
  byte[] b=new byte[28+token.length];b[0]=0x45;put(b,2,b.length);b[8]=64;b[9]=17;
  System.arraycopy(PEER,0,b,12,4);System.arraycopy(LOCAL,0,b,16,4);put(b,10,checksum(b,20));
  put(b,20,PORT);put(b,22,localPort);put(b,24,8+token.length);
  System.arraycopy(token,0,b,28,token.length);
  return b; // IPv4 UDP checksum zero is allowed.
 }
 static String verdict(boolean outbound,boolean inbound,boolean isolated,boolean unchanged,boolean cleanup){
  if(!isolated||!unchanged)return "FAIL_ISOLATION";
  if(!cleanup)return "FAIL_CLEANUP";
  return outbound&&inbound?"PASS_ISOLATED_UDP":"FAIL_PACKET";
 }
 private GatewayPacketProof(){}
}
