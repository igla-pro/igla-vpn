package pro.igla.vpn;
import java.nio.*;
import java.util.*;
/** Small, bounded protocol probes. No real user media or TURN credentials. */
final class UdpDiagnosticPolicy {
 static final int QUIC_RESERVED=0x0a1a2a3a;
 static byte[] turnRequest(byte[] id){
  if(id.length!=12)throw new IllegalArgumentException();
  return ByteBuffer.allocate(28).putShort((short)3).putShort((short)8).putInt(StunBinding.COOKIE).put(id)
   .putShort((short)0x0019).putShort((short)4).putInt(0x11000000).array();
 }
 static int turnReply(byte[] data,int length,byte[] id){
  if(length<20||length>data.length||id.length!=12)return 0;
  ByteBuffer b=ByteBuffer.wrap(data,0,length);int type=b.getShort()&65535,n=b.getShort()&65535;
  if((type!=0x0113&&type!=0x0103)||n!=length-20||(n&3)!=0||b.getInt()!=StunBinding.COOKIE)return 0;
  byte[] got=new byte[12];b.get(got);if(!Arrays.equals(got,id))return 0;
  int code=0;
  while(b.remaining()>=4){
   int attr=b.getShort()&65535,size=b.getShort()&65535,padded=(size+3)&~3;
   if(padded>b.remaining())return 0;int end=b.position()+padded;
   if(attr==9&&size>=4){int reserved=b.getShort()&65535,cls=b.get()&255,num=b.get()&255;if(reserved!=0||cls<3||cls>6||num>99)return 0;code=cls*100+num;}
   b.position(end);
  }
  return type==0x0103?200:code;
 }
 static byte[] quicRequest(byte[] dcid,byte[] scid,int size){
  if(dcid.length!=8||scid.length!=8||size<1200||size>1450)throw new IllegalArgumentException();
  return ByteBuffer.allocate(size).put((byte)0xc0).putInt(QUIC_RESERVED).put((byte)8).put(dcid).put((byte)8).put(scid).array();
 }
 static boolean quicReply(byte[] data,int len,byte[] dcid,byte[] scid){
  if(len<7||len>data.length||dcid.length!=8||scid.length!=8)return false;
  ByteBuffer b=ByteBuffer.wrap(data,0,len);
  if((b.get()&0x80)==0||b.getInt()!=0)return false;
  if((b.get()&255)!=8||b.remaining()<9)return false;
  byte[] dest=new byte[8];b.get(dest);if(!Arrays.equals(dest,scid)||(b.get()&255)!=8||b.remaining()<12)return false;
  byte[] src=new byte[8];b.get(src);if(!Arrays.equals(src,dcid)||(b.remaining()&3)!=0)return false;
  boolean any=false;while(b.remaining()>=4){int v=b.getInt();if(v==QUIC_RESERVED||v==0)return false;any=true;}return any;
 }
 static String stats(int sent,List<Long> rtts){
  if(sent<0||rtts.size()>sent)throw new IllegalArgumentException();
  if(rtts.isEmpty())return "0/"+sent+" ответов";
  long min=Long.MAX_VALUE,max=0,sum=0,variation=0,prev=-1;
  for(long r:rtts){if(r<0)throw new IllegalArgumentException();min=Math.min(min,r);max=Math.max(max,r);sum+=r;if(prev>=0)variation+=Math.abs(r-prev);prev=r;}
  return rtts.size()+"/"+sent+" ответов · RTT min/avg/max "+min+"/"+Math.round((double)sum/rtts.size())+"/"+max+" мс · вариация RTT "+(rtts.size()<2?"—":Math.round((double)variation/(rtts.size()-1))+" мс");
 }
 private UdpDiagnosticPolicy(){}
}
