package pro.igla.vpn;
import java.nio.*;
import java.util.Arrays;
/** RFC 8489 binding messages; no credentials or user traffic. */
final class StunBinding {
 static final int COOKIE=0x2112a442;
 static byte[] request(byte[] id){
  if(id.length!=12)throw new IllegalArgumentException("transaction ID");
  return ByteBuffer.allocate(20).putShort((short)1).putShort((short)0).putInt(COOKIE).put(id).array();
 }
 static final class Mapping {
  final byte[] address;final int port;
  Mapping(byte[] a,int p){address=a;port=p;}
  boolean same(Mapping other){return other!=null&&port==other.port&&Arrays.equals(address,other.address);}
  boolean sameAddress(Mapping other){return other!=null&&Arrays.equals(address,other.address);}
 }
 static Mapping response(byte[] data,int length,byte[] id){
  if(data==null||id==null||id.length!=12||length<20||length>data.length)return null;
  ByteBuffer b=ByteBuffer.wrap(data,0,length).order(ByteOrder.BIG_ENDIAN);
  if((b.getShort()&0xffff)!=0x0101)return null;
  int size=b.getShort()&0xffff;
  if((size&3)!=0||size!=length-20||b.getInt()!=COOKIE)return null;
  byte[] got=new byte[12];b.get(got);if(!Arrays.equals(got,id))return null;
  Mapping xor=null,plain=null;
  while(b.remaining()>=4){
   int type=b.getShort()&0xffff,n=b.getShort()&0xffff,padded=(n+3)&~3;
   if(padded>b.remaining())return null;int next=b.position()+padded;
   if(type==0x0020||type==0x0001){
    if(n!=8&&n!=20)return null;
    if(b.get()!=0)return null;int family=b.get()&255,port=b.getShort()&0xffff;
    int count=family==1?4:family==2?16:0;
    if(count==0||n!=4+count||port==0)return null;
    byte[] addr=new byte[count];b.get(addr);
    if(type==0x0020){port^=COOKIE>>>16;if(port==0)return null;byte[] mask=ByteBuffer.allocate(16).putInt(COOKIE).put(id).array();for(int i=0;i<count;i++)addr[i]^=mask[i];xor=new Mapping(addr,port);}
    else plain=new Mapping(addr,port);
   }
   b.position(next);
  }
  return xor!=null?xor:plain;
 }
 private StunBinding(){}
}
