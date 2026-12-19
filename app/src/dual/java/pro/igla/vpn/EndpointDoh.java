package pro.igla.vpn;

import android.net.Network;
import android.net.InetAddresses;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URL;
import java.net.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

/** Bootstrap only for the configured proxy server's physical hostname.
 * Same resolver already used by sing-box. Never answers ordinary app DNS,
 * substitutes certificate names, or disables HTTPS validation. */
@android.annotation.TargetApi(29)
final class EndpointDoh {
    private EndpointDoh(){}
    static final class Answer {
        final List<InetAddress> addresses; final String reason; final long ttlMs;
        Answer(List<InetAddress> addresses,String reason,long ttlMs){
            this.addresses=addresses;this.reason=reason;this.ttlMs=ttlMs;
        }
    }
    static String normalize(String value){
        if(value==null||value.isEmpty()||value.length()>253||value.indexOf(':')>=0
                ||value.matches("[0-9.]+"))return "";
        try{
            String host=java.net.IDN.toASCII(value,java.net.IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            if(host.endsWith("."))host=host.substring(0,host.length()-1);
            if(!host.contains("."))return "";
            // Do not send obvious private/local naming spaces to a public resolver.
            for(String suffix:new String[]{".local",".localhost",".lan",".internal",".home",".corp",".home.arpa",".test",".invalid",".example",".onion"})
                if(host.endsWith(suffix))return "";
            return host;
        }catch(IllegalArgumentException invalid){return "";}
    }
    static Answer resolve(Network network,String host){
        long deadline=SystemClock.elapsedRealtime()+2500;
        Answer a=query(network,host,1,deadline);
        if(SystemClock.elapsedRealtime()+300>=deadline)return a;
        // Preserve both address families when available within the lookup budget.
        Answer aaaa=query(network,host,28,deadline);
        if(a.addresses.isEmpty()&&aaaa.addresses.isEmpty())
            return new Answer(Collections.emptyList(),a.reason+"; "+aaaa.reason,1500);
        if(a.addresses.isEmpty())return aaaa;
        if(aaaa.addresses.isEmpty())return a;
        List<InetAddress> combined=new ArrayList<>(a.addresses);combined.addAll(aaaa.addresses);
        return new Answer(combined,"endpoint DoH Cloudflare resolved A+AAAA",Math.min(a.ttlMs,aaaa.ttlMs));
    }
    private static Answer query(Network network,String host,int type,long deadline){
        HttpsURLConnection c=null;
        try{
            int budget=(int)Math.max(1,deadline-SystemClock.elapsedRealtime());
            String ascii=normalize(host);
            if(ascii.isEmpty())return fail("endpoint DoH invalid host");
            // Literal resolver address avoids recursively using the broken system DNS.
            URL url=new URL("https://1.1.1.1/dns-query?name="+ascii+"&type="+type);
            c=(HttpsURLConnection)network.openConnection(url,Proxy.NO_PROXY);
            c.setInstanceFollowRedirects(false);c.setUseCaches(false);
            c.setConnectTimeout(Math.min(budget,1100));c.setReadTimeout(Math.min(budget,1100));
            c.setRequestProperty("Accept","application/dns-json");
            if(c.getResponseCode()!=200)return fail("endpoint DoH HTTP error");
            String contentType=c.getContentType();
            if(contentType==null||!contentType.toLowerCase(Locale.ROOT).startsWith("application/dns-json"))
                return fail("endpoint DoH unexpected content type");
            ByteArrayOutputStream bytes=new ByteArrayOutputStream();
            try(InputStream in=c.getInputStream()){
                byte[] buf=new byte[2048];
                for(int n;(n=in.read(buf))!=-1;){
                    if(SystemClock.elapsedRealtime()>=deadline||bytes.size()+n>32768)
                        return fail("endpoint DoH response limit");
                    bytes.write(buf,0,n);
                }
            }
            if(SystemClock.elapsedRealtime()>=deadline)return fail("endpoint DoH timeout");
            JSONObject root=new JSONObject(new String(bytes.toByteArray(),StandardCharsets.UTF_8));
            int status=root.optInt("Status",-1);
            if(status!=0)return fail("endpoint DoH rcode="+status);
            JSONArray questions=root.getJSONArray("Question");
            JSONObject question=questions.getJSONObject(0);
            if(questions.length()!=1||question.optInt("type")!=type||!ascii.equals(normalize(question.optString("name"))))
                return fail("endpoint DoH question mismatch");
            JSONArray records=root.optJSONArray("Answer");
            if(records==null||records.length()>128)return fail("endpoint DoH no answer");
            // Only accept addresses reachable from this question through CNAME
            // records; never use an unrelated address from the answer section.
            Set<String> names=new HashSet<>();names.add(ascii);
            long ttl=30;
            for(int pass=0;pass<8;pass++){
                boolean changed=false;
                for(int i=0;i<records.length();i++){
                    JSONObject r=records.optJSONObject(i);
                    if(r==null||r.optInt("type")!=5||!names.contains(normalize(r.optString("name"))))continue;
                    String alias=normalize(r.optString("data"));
                    if(!alias.isEmpty()){changed|=names.add(alias);ttl=Math.min(ttl,Math.max(0,r.optLong("TTL",0)));}
                }
                if(!changed)break;
            }
            List<InetAddress> addresses=new ArrayList<>();
            for(int i=0;i<records.length()&&addresses.size()<16;i++){
                JSONObject r=records.optJSONObject(i);
                if(r==null||r.optInt("type")!=type||!names.contains(normalize(r.optString("name"))))continue;
                try{
                    InetAddress address=InetAddresses.parseNumericAddress(r.optString("data"));
                    if(address.getAddress().length!=(type==1?4:16))continue;
                    if(!addresses.contains(address))addresses.add(address);
                    ttl=Math.min(ttl,Math.max(0,r.optLong("TTL",0)));
                }catch(IllegalArgumentException invalid){}
            }
            if(addresses.isEmpty())return fail("endpoint DoH no IP");
            return new Answer(addresses,"endpoint DoH Cloudflare resolved",ttl*1000);
        }catch(Exception error){
            return fail("endpoint DoH "+error.getClass().getSimpleName());
        }finally{if(c!=null)c.disconnect();}
    }
    private static Answer fail(String reason){return new Answer(Collections.emptyList(),reason,1500);}
}
