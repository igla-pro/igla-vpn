package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
public class ServerImportPolicyTest{
 static final String V="vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@192.0.2.1:443?encryption=none";
 @Test public void fileUtf8BomAndLimits()throws Exception{
  String value=ServerImportPolicy.read(new ByteArrayInputStream(("\uFEFF"+V+"#Тест\n").getBytes(StandardCharsets.UTF_8)));
  assertEquals(V+"#Тест",value);assertEquals(1,Subscription.decode(value).size());
  try{ServerImportPolicy.read(new ByteArrayInputStream(new byte[ServerImportPolicy.LIMIT+1]));fail();}catch(IOException expected){}
  try{ServerImportPolicy.read(new ByteArrayInputStream(new byte[]{(byte)0xc3,0x28}));fail();}catch(IOException expected){}
  try{ServerImportPolicy.checked(" ");fail();}catch(IllegalArgumentException expected){}
 }
 @Test public void sourceFilterAndUrls(){
  Profile a=Profile.parse(V),b=Profile.parse(V.replace("192.0.2.1","192.0.2.2"));
  Set<String> ids=Collections.singleton(ProfileList.identity(a));
  assertTrue(ServerImportPolicy.includes(null,b));assertTrue(ServerImportPolicy.includes(ids,a));assertFalse(ServerImportPolicy.includes(ids,b));assertFalse(ServerImportPolicy.includes(Collections.emptySet(),a));
  assertTrue(ServerImportPolicy.isUrl("https://example.com/sub"));assertFalse(ServerImportPolicy.isUrl(V));assertFalse(ServerImportPolicy.isUrl("https://example.com/sub\n"+V));
 }
}
