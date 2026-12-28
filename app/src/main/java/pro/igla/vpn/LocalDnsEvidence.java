package pro.igla.vpn;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Consumer;

/** Read-only, bounded diagnostics of DNS replies for google.com and www.google.com. */
final class LocalDnsEvidence {
    private LocalDnsEvidence(){}
    private static int word(byte[] b,int p){
        if(p<0||p>b.length-2)throw new IllegalArgumentException();
        return ((b[p]&255)<<8)|(b[p+1]&255);
    }
    private static int nameEnd(byte[] b,int p,int end){
        for(int labels=0;labels<128&&p<end;labels++){
            int n=b[p++]&255;
            if(n==0)return p;
            if((n&192)==192){if(p>=end)throw new IllegalArgumentException();return p+1;}
            if(n>63||n>end-p)throw new IllegalArgumentException();
            p+=n;
        }
        throw new IllegalArgumentException();
    }
    private static String qname(byte[] b){
        StringJoiner name=new StringJoiner(".");
        int p=12;
        for(int labels=0;labels<128&&p<b.length;labels++){
            int n=b[p++]&255;
            if(n==0)return name.toString().toLowerCase(Locale.ROOT);
            if(n>63||n>b.length-p||p+n>267)throw new IllegalArgumentException();
            name.add(new String(b,p,n,StandardCharsets.US_ASCII));p+=n;
        }
        throw new IllegalArgumentException();
    }
    private static String type(int t){
        switch(t){case 1:return "A";case 28:return "AAAA";case 64:return "SVCB";case 65:return "HTTPS";default:return Integer.toString(t);}
    }
    private static void addresses(Set<String> items,byte[] b,int start,int size,int width,String prefix)throws Exception{
        if(size%width!=0)return;
        for(int p=start;p<start+size&&items.size()<10;p+=width)
            items.add(prefix+InetAddress.getByAddress(Arrays.copyOfRange(b,p,p+width)).getHostAddress());
    }
    static String describe(byte[] b){
        try{
            if(b.length<12||(b[2]&128)==0||word(b,4)!=1)return null;
            String name=qname(b);
            if(!"google.com".equals(name)&&!"www.google.com".equals(name))return null;
            int p=nameEnd(b,12,b.length),qtype=word(b,p);
            if(qtype!=1&&qtype!=28&&qtype!=64&&qtype!=65)return null;
            p+=4;
            int count=word(b,6),https=0,svcb=0;
            Set<String> items=new LinkedHashSet<>();
            for(int i=0;i<count;i++){
                p=nameEnd(b,p,b.length);
                int type=word(b,p),clazz=word(b,p+2),len=word(b,p+8);p+=10;
                if(len>b.length-p)throw new IllegalArgumentException();
                int end=p+len;
                if(clazz==1){
                    if(type==1&&len==4)addresses(items,b,p,len,4,"");
                    if(type==28&&len==16)addresses(items,b,p,len,16,"");
                    if((type==64||type==65)&&len>=3){
                        if(type==65)https++;else svcb++;
                        int q=nameEnd(b,p+2,end);
                        while(q+4<=end){
                            int k=word(b,q),n=word(b,q+2);q+=4;
                            if(n>end-q)throw new IllegalArgumentException();
                            if(k==4)addresses(items,b,q,n,4,"hint:");
                            if(k==6)addresses(items,b,q,n,16,"hint:");
                            if(k==1){
                                int a=q;
                                while(a<q+n){
                                    int z=b[a++]&255;
                                    if(z>q+n-a)break;
                                    String alpn=new String(b,a,z,StandardCharsets.US_ASCII);
                                    if(("h3".equals(alpn)||"h2".equals(alpn)||"http/1.1".equals(alpn))&&items.size()<10)items.add("ALPN:"+alpn);
                                    a+=z;
                                }
                            }
                            q+=n;
                        }
                    }
                }
                p=end;
            }
            return name+" "+type(qtype)+" · RCODE="+(b[3]&15)+
                ((b[2]&2)!=0?" · TC=1":"")+" · AN="+count+" · HTTPS="+https+" SVCB="+svcb+
                (items.isEmpty()?"":" · "+String.join(", ",items));
        }catch(Exception ignored){return null;} // diagnostics never affect forwarding
    }
    /** Observe TCP DNS length-prefixed frames without delaying forwarding. */
    static final class Tcp{
        private int hi=-1,used;
        private byte[] frame;
        void accept(byte[] b,int length,Consumer<byte[]> sink){
            for(int p=0;p<length;){
                if(frame==null){
                    if(hi<0){hi=b[p++]&255;continue;}
                    frame=new byte[(hi<<8)|(b[p++]&255)];hi=-1;used=0;
                }
                int n=Math.min(length-p,frame.length-used);
                System.arraycopy(b,p,frame,used,n);p+=n;used+=n;
                if(used==frame.length){byte[] done=frame;frame=null;sink.accept(done);}
            }
        }
    }
}
