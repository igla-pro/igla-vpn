package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class ProfileTest {
 @Test public void pastedProfilesDoNotCollapse(){
  String a="vless://example@example.org:443#First";
  String b="socks://192.0.2.1:1080#Second";
  String c="trojan://secret@example.org:443#Third";
  for(String sep:new String[]{"\n","\r","\r\n"," ","\u00a0","\u2028","\\n",""}){
   java.util.List<Profile> items=Subscription.decode(a+sep+b+sep+c);
   assertEquals("separator "+sep,3,items.size());
   assertEquals(a,items.get(0).raw); assertEquals(b,items.get(1).raw); assertEquals(c,items.get(2).raw);
  }
 }
 @Test public void base64SubscriptionStillImports(){
  String plain="socks://192.0.2.1:1080#One\nsocks://192.0.2.2:1080#Two";
  assertEquals(2,Subscription.decode(java.util.Base64.getEncoder().encodeToString(plain.getBytes(java.nio.charset.StandardCharsets.UTF_8))).size());
 }
 @Test public void vless(){assertEquals("vless",Profile.parse("vless://example@example.org:443").protocol);}
 @Test(expected=IllegalArgumentException.class) public void invalid(){Profile.parse("https://example.org");}
 @Test(expected=IllegalArgumentException.class) public void missingPort(){Profile.parse("trojan://secret@example.org");}
}