package pro.igla.vpn;
import java.net.*;
import java.util.Arrays;
/** IPv6 UDP packet proof on the unselected TEST TUN only. */
final class GatewayOnlineV6Packet {
 static int u16(byte[] b,int o){return ((b[o]&255)<<8)|(b[o+1]&255);}
 static void put(byte[] b,int o,int v){b[o]=(byte)(v>>8);b[o+1]=(byte)v;}
 static int checksum(byte[] b,int len){
  long sum=0;for(int i=8;i<40;i+=2)sum+=u16(b,i);sum+=len+17;
  for(int i=40;i<40+len;i+=2)sum+=((b[i]&255)<<8)|(i+1<40+len?b[i+1]&255:0);
  while((sum>>16)!=0)sum=(sum&65535)+(sum>>16);return (int)(~sum)&65535;
 }
 static byte[] reply(byte[] b,int n,byte[] local,byte[] remote,int port,byte[] nonce){
  if(n!=48+nonce.length||b.length<n||(b[0]&240)!=96||b[6]!=17||u16(b,4)!=8+nonce.length||u16(b,40)!=port||u16(b,42)!=53||u16(b,44)!=8+nonce.length)return null;
  if(!Arrays.equals(local,Arrays.copyOfRange(b,8,24))||!Arrays.equals(remote,Arrays.copyOfRange(b,24,40))||!Arrays.equals(nonce,Arrays.copyOfRange(b,48,n)))return null;
  byte[] r=Arrays.copyOf(b,n);System.arraycopy(remote,0,r,8,16);System.arraycopy(local,0,r,24,16);r[7]=64;put(r,40,53);put(r,42,port);put(r,46,0);
  for(int i=48;i<n;i++)r[i]^=0x5a;int c=checksum(r,n-40);put(r,46,c==0?65535:c);return r;
 }
 private GatewayOnlineV6Packet(){}
}
