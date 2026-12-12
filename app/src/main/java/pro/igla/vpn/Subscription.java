package pro.igla.vpn;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
public final class Subscription {
 public static List<Profile> decode(String body){
 String s=body.trim();
 if(!s.contains("://")){try{s=new String(Base64.getMimeDecoder().decode(s),StandardCharsets.UTF_8);}catch(IllegalArgumentException e){throw new IllegalArgumentException("Unsupported subscription format");}}
 List<Profile> profiles=new ArrayList<>();
 for(String line:s.split("\\r?\\n")){try{profiles.add(Profile.parse(line));}catch(IllegalArgumentException ignored){}}
 if(profiles.isEmpty())throw new IllegalArgumentException("No supported profiles");
 return profiles;
 }
 public static List<Profile> fetch(String address)throws IOException{
 URL url=new URL(address);
 if(!"https".equals(url.getProtocol()))throw new IOException("HTTPS required");
 HttpURLConnection c=(HttpURLConnection)url.openConnection();
 c.setInstanceFollowRedirects(false);c.setConnectTimeout(15000);c.setReadTimeout(15000);c.setRequestProperty("User-Agent","igLA-VPN/0.2");
 try{if(c.getResponseCode()!=200)throw new IOException("HTTP "+c.getResponseCode());
 try(InputStream in=c.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
 byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){if(out.size()+n>2097152)throw new IOException("Subscription too large");out.write(b,0,n);}
 return decode(new String(out.toByteArray(),StandardCharsets.UTF_8));}
 }finally{c.disconnect();}
 }
}