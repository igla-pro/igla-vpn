package pro.igla.vpn;
import java.io.IOException;
import java.util.Arrays;
final class GatewayComplexPolicy {
 static boolean passed(int server,int client){return server==255&&client==511;}
 static byte[] dns(byte[] q)throws IOException{
  byte[] suffix={2,113,97,7,105,110,118,97,108,105,100,0,0,1,0,1};
  if(q.length!=12+suffix.length||q[2]!=1||q[3]!=0||q[4]!=0||q[5]!=1)throw new IOException("DNS question");
  for(int i=6;i<12;i++)if(q[i]!=0)throw new IOException("DNS counts");
  for(int i=0;i<suffix.length;i++)if(q[12+i]!=suffix[i])throw new IOException("DNS name");
  byte[] r=Arrays.copyOf(q,q.length+16);r[2]=(byte)0x81;r[3]=(byte)0x80;r[7]=1;
  byte[] answer={(byte)0xc0,12,0,1,0,1,0,0,0,0,0,4,(byte)192,0,2,42};System.arraycopy(answer,0,r,q.length,16);return r;
 }

 private GatewayComplexPolicy(){}
}
