package pro.igla.vpn;
import java.io.*;
import java.nio.*;
import java.nio.charset.*;
import java.util.Set;
/** Bounded common import path for untrusted text, QR, and SAF files. */
final class ServerImportPolicy {
 static final int LIMIT=Subscription.LIMIT;
 static String checked(String raw){
  if(raw==null||raw.length()>LIMIT)throw new IllegalArgumentException("Invalid import");
  String value=raw.trim();if(value.startsWith("\uFEFF"))value=value.substring(1).trim();
  if(value.isEmpty()||value.indexOf(0)>=0||value.getBytes(StandardCharsets.UTF_8).length>LIMIT)throw new IllegalArgumentException("Invalid import");
  return value;
 }
 static String read(InputStream input)throws IOException{
  ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] buffer=new byte[8192];int n;
  while((n=input.read(buffer))!=-1){if(n==0)continue;if(n>LIMIT-out.size())throw new IOException("Import too large");out.write(buffer,0,n);}
  String value=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(out.toByteArray())).toString();
  return checked(value);
 }
 static boolean isUrl(String value){return value.startsWith("https://")&&!value.matches("(?s).*\\s.*");}
 static boolean includes(Set<String> ids,Profile profile){return ids==null||ids.contains(ProfileList.identity(profile));}
 private ServerImportPolicy(){}
}
