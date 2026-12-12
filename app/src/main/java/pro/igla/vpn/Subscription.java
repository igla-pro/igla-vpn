package pro.igla.vpn;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
public final class Subscription {
 public static List<Profile> decode(String body){
 String s=body.trim().replace("\uFEFF","");
 if(s.startsWith("<"))throw new IllegalArgumentException("Server returned HTML, not a subscription");
 if(s.startsWith("{")||s.startsWith("["))throw new IllegalArgumentException("JSON subscription not supported yet");
 if(!s.contains("://")){try{s=new String(decodeBase64(s),StandardCharsets.UTF_8);}catch(IllegalArgumentException e){throw new IllegalArgumentException("Unsupported subscription format");}}
 List<Profile> profiles=new ArrayList<>();
 for(String line:s.split("\\r?\\n")){try{profiles.add(Profile.parse(line));}catch(IllegalArgumentException ignored){}}
 if(profiles.isEmpty())throw new IllegalArgumentException("No supported profiles");
 return profiles;
 }
 private static byte[] decodeBase64(String s){String clean=s.replaceAll("\\s","");try{return Base64.getDecoder().decode(clean);}catch(IllegalArgumentException e){return Base64.getUrlDecoder().decode(clean);}}
 public static List<Profile> fetch(String address)throws IOException{
 URL url=new URL(address);
 if(!"https".equals(url.getProtocol()))throw new IOException("HTTPS required");
 for(int hop=0;hop<6;hop++){
 HttpURLConnection c=(HttpURLConnection)url.openConnection();
 c.setInstanceFollowRedirects(false);c.setConnectTimeout(15000);c.setReadTimeout(15000);c.setRequestProperty("User-Agent","igLA-VPN/0.2");
 try{int code=c.getResponseCode();if(code>=300&&code<400){String location=c.getHeaderField("Location");if(location==null)throw new IOException("Redirect without Location");url=new URL(url,location);if(!"https".equals(url.getProtocol()))throw new IOException("Insecure redirect rejected");continue;}if(code!=200)throw new IOException("HTTP "+code);
 try(InputStream in=c.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
 byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){if(out.size()+n>2097152)throw new IOException("Subscription too large");out.write(b,0,n);}
 return decode(new String(out.toByteArray(),StandardCharsets.UTF_8));}
 }finally{c.disconnect();}
 }
 throw new IOException("Too many redirects");
 }
}