package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import static org.junit.Assert.*;

public class SubscriptionMetadataTest {
 private static final String P="socks://192.0.2.1:1080#One", Q="vless://synthetic@example.org:443#Two";
 private static Subscription.Result decode(String body){return Subscription.decodeResult(body,Collections.emptyMap(),null);}
 @Test public void headerPriorityCaseInsensitiveAndAlias(){
  Map<String,List<String>> headers=new HashMap<>();
  headers.put("SUBSCRIPTION-NAME",Arrays.asList("Header title"));
  headers.put("Profile-Update-Interval",Arrays.asList("6"));
  Subscription.Result r=Subscription.decodeResult("#profile-title: Body title\n#profile-update-interval: 12\n"+P,headers,null);
  assertEquals("Header title",r.metadata.values.get("profile-title"));
  assertEquals(6L,r.metadata.values.get("profile-update-interval"));
  assertEquals("header",r.metadata.origins.get("profile-title"));
  assertEquals(1,r.profiles.size());
 }
 @Test public void invalidAndDuplicateHeaderFallback(){
  Map<String,List<String>> h=new HashMap<>();
  h.put("profile-title",Arrays.asList("One","Two"));
  h.put("profile-update-interval",Arrays.asList("-9"));
  Subscription.Result r=Subscription.decodeResult("#profile-title: Valid\n#profile-update-interval: 24\n"+P,h,null);
  assertEquals("Valid",r.metadata.values.get("profile-title"));
  assertEquals(24L,r.metadata.values.get("profile-update-interval"));
  assertEquals("body",r.metadata.origins.get("profile-title"));
  assertEquals(2,r.metadata.invalid);
 }
 @Test public void base64BodyAndField(){
  String title=Base64.getEncoder().encodeToString("Подписка".getBytes(StandardCharsets.UTF_8));
  String raw="#profile-title: base64:"+title+"\n#profile-description: Description\n"+P+"\n"+Q;
  Subscription.Result r=decode(Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8)));
  assertEquals("Подписка",r.metadata.values.get("profile-title"));
  assertEquals("Description",r.metadata.values.get("profile-description"));
  assertEquals(2,r.profiles.size());
  assertEquals(decode(raw).sourceId,r.sourceId);
 }
 @Test public void trafficExpiryAndSeparateIntervals(){
  Subscription.Result r=decode("#subscription-userinfo: upload=1;download=2;total=300;expire=1900000000000\n"+
      "#profile-update-interval: 12\n#routing-geo-update-interval: 0\n"+P);
  Map<?,?> m=(Map<?,?>)r.metadata.values.get("subscription-userinfo");
  assertEquals(1900000000L,m.get("expire"));assertEquals(300L,m.get("total"));
  assertEquals(12L,r.metadata.values.get("profile-update-interval"));
  assertEquals(0L,r.metadata.values.get("routing-geo-update-interval"));
  assertTrue(((Map<?,?>)decode("#subscription-userinfo: 0\n"+P).metadata.values.get("subscription-userinfo")).isEmpty());
 }
 @Test public void commandsDoNotBecomeProfilesOrPersist()throws Exception{
  Subscription.Result r=decode("#banner: "+Q+"\n#new-url: https://example.org/token\n#UseChunkFiles: true\n"+
     "://autorouting/onadd/https://example.org/secret-token\n#unknown: "+Q+"\n"+P);
  assertEquals(1,r.profiles.size());assertEquals(P,r.profiles.get(0).raw);
  assertTrue(r.metadata.routingOffered);assertTrue(r.metadata.obsoleteChunks);
  String receipt=r.metadata.receipt(r,1,1000).toString();
  assertFalse(receipt.contains("secret-token"));assertFalse(receipt.contains("example.org"));assertFalse(receipt.contains("synthetic"));
 }
 @Test public void rejectsOversizeAndInvalidMetadata(){
  Subscription.Result r=decode("#profile-title: "+String.join("",Collections.nCopies(101,"a"))+"\n"+
     "#routing-geo-update-interval: 8761\n#subscription-userinfo: total=-1\n"+P);
  assertTrue(r.metadata.values.isEmpty());assertEquals(3,r.metadata.invalid);
  try{decode(String.join("",Collections.nCopies(Subscription.LIMIT+1,"a")));fail("oversize");}
  catch(IllegalArgumentException expected){assertEquals("Subscription too large",expected.getMessage());}
 }
 @Test public void receiptDedupAndBoundedHistory()throws Exception{
  String previous="[]";
  for(int i=0;i<20;i++){
   Subscription.Result r=Subscription.decodeResult(P,Collections.emptyMap(),"https://example.org/sub/"+i);
   previous=SubscriptionMetadata.store(previous,r.metadata.receipt(r,1,i));
  }
  assertEquals(16,new JSONArray(previous).length());
  Subscription.Result r=Subscription.decodeResult("#profile-title: Updated\n"+P,Collections.emptyMap(),"https://example.org/sub/19");
  previous=SubscriptionMetadata.store(previous,r.metadata.receipt(r,0,100));
  JSONArray all=new JSONArray(previous);
  assertEquals(16,all.length());assertEquals("Updated",all.getJSONObject(0).getJSONObject("values").getString("profile-title"));
  assertFalse(previous.contains("https://"));assertFalse(previous.contains(P));
 }
 @Test public void manualUrlPolicy()throws Exception{
  URL base=Subscription.validateUrl("https://example.org/sub?token=test");
  assertEquals("https://example.org/next",Subscription.redirect(base,"/next").toExternalForm());
  for(String invalid:new String[]{"http://example.org/","https://user:pass@example.org/","https://example.org:8443/","https://localhost/","file:///tmp/test","https://example.org/#x"}){
   try{Subscription.validateUrl(invalid);fail(invalid);}catch(java.io.IOException expected){}
  }
  try{Subscription.redirect(base,"https://other.example.org/");fail("cross origin");}catch(java.io.IOException expected){}
  for(String ip:new String[]{"127.0.0.1","10.0.0.1","192.168.1.1","100.64.0.1","169.254.1.1","::1","fc00::1","192.0.2.1","198.51.100.1","203.0.113.1"})
   assertFalse(ip,Subscription.publicAddress(InetAddress.getByName(ip)));
  assertTrue(Subscription.publicAddress(InetAddress.getByName("8.8.8.8")));
 }
 @Test public void legacyProfileSeparatorsPreserved(){
  for(String sep:new String[]{"\n","\r","\r\n"," ","\u00a0","\u2028","\\n",""})
   assertEquals("separator "+sep,2,decode(P+sep+Q).profiles.size());
  assertEquals(1,decode(P+"\\n#unknown: "+Q).profiles.size());
 }
}
