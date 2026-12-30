package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import static org.junit.Assert.*;

public class RoutingOfferTest {
 private static final String P="socks://192.0.2.1:1080#QA";
 private static final String JSON="{\"Name\":\"Sample\",\"GlobalProxy\":\"true\",\"RouteOrder\":\"block-proxy-direct\","
  +"\"DomainStrategy\":\"IPIfNonMatch\",\"BlockSites\":[\"geosite:category-ads-all\"],\"ProxySites\":[\"full:chosen.example\"],"
  +"\"DirectSites\":[\"geosite:youtube\",\"domain:example.org\"],\"DirectIp\":[\"geoip:de\",\"192.0.2.0/24\"],"
  +"\"RemoteDNSType\":\"DoU\",\"RemoteDNSIP\":\"8.8.8.8\",\"DomesticDNSType\":\"DoU\",\"DomesticDNSIP\":\"77.88.8.8\","
  +"\"FakeDNS\":\"false\",\"DnsHosts\":{\"static.example\":\"192.0.2.44\"},"
  +"\"UseChunkFiles\":\"true\"}";
 private static String encoded(String s){return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));}
 private static void rejected(String s)throws Exception{try{RoutingOffer.parse(s);fail("must reject unsupported input");}catch(IllegalArgumentException|JSONException expected){}}
 @Test public void jsonBase64DeepLinkAndTypedRoundTrip()throws Exception{
  RoutingOffer first=RoutingOffer.parse(JSON);
  for(String raw:new String[]{encoded(JSON),"base64:"+encoded(JSON),"incy://routing/onadd/"+encoded(JSON),"://routing/add/"+encoded(JSON)}){
   RoutingOffer r=RoutingOffer.parse(raw);
   assertEquals(first.ruleText,r.ruleText);
   assertEquals(first.remote,r.remote);
  }
  RoutingOffer r=RoutingOffer.deserialize(first.serialize());
  assertEquals("Sample",r.name);assertFalse(r.geoSourceIgnored);assertFalse(r.chunksIgnored);
  assertFalse(r.serialize().toString().contains("token-secret"));
  assertEquals(RoutingSettings.DomainStrategy.IP_IF_NON_MATCH,r.strategy);
  assertTrue(r.ruleText.contains("block geosite category-ads-all"));
  assertTrue(r.ruleText.contains("proxy exact chosen.example"));
  assertTrue(r.ruleText.contains("direct geoip de"));
 }
 @Test public void safeDraftPreservesOtherSettings()throws Exception{
  RoutingOffer r=RoutingOffer.parse(JSON);
  RoutingSettings old=new RoutingSettings(RoutingSettings.Mode.EXCLUDED,RoutingSettings.Apps.INCLUDE,
   Arrays.asList("old.example"),Arrays.asList("org.example.app"),Collections.emptyList(),true,Arrays.asList("ads.example"));
  RoutingOffer.Draft d=r.draft(old,DnsSettings.defaults(),ConnectionSettings.defaults(),EngineManager.XRAY);
  assertEquals(old.apps,d.routing.apps);assertEquals(old.packages,d.routing.packages);assertTrue(d.routing.blockAds);assertEquals(old.ads,d.routing.ads);
  assertEquals(RoutingSettings.Action.PROXY,d.routing.fallback());
  assertEquals("udp://8.8.8.8:53",d.dns.remote.address());assertEquals("udp://77.88.8.8:53",d.dns.domestic.address());
  assertTrue(d.dns.enabled);assertTrue(d.dns.split);assertFalse(d.dns.fake);
  assertEquals("static.example 192.0.2.44",d.dns.hostText());
  String preview=r.preview(d);assertTrue(preview.contains("Direct отправляет трафик вне VPN"));assertFalse(preview.contains("UseChunkFiles"));
  assertFalse(preview.contains("token-secret"));
 }
 @Test public void incompatibleEngineRejected()throws Exception{
  RoutingOffer r=RoutingOffer.parse(JSON);
  try{r.draft(RoutingSettings.defaults(),DnsSettings.defaults(),ConnectionSettings.defaults(),EngineManager.SING);fail();}
  catch(IllegalArgumentException expected){}
 }
 @Test public void refusesArbitraryConfigsExternalCommandsAndUnsafeDefault()throws Exception{
  for(String s:new String[]{"off","://routing/off","https://example.org/profile.json","://autorouting/onadd/https://example.org/p",
   "{\"outbounds\":[]}",
   "{\"unrecognized\":true}"})rejected(s);
 }
 @Test public void unsupportedRulesRemainPassive()throws Exception{
  for(String raw:new String[]{"{\"RouteOrder\":\"direct-proxy-block\"}","{\"DirectSites\":[\"regexp:.*\"]}","{\"DirectIp\":[\"geoip:unknown\"]}","{\"BlockSites\":[\"ext:foo:bar\"]}","{\"DomainStrategy\":\"unknown\"}"}){
   RoutingOffer offer=RoutingOffer.parse(raw);assertFalse(offer.completeRouting);assertFalse(offer.issues.isEmpty());
  }
  assertFalse(RoutingOffer.parse("{\"GlobalProxy\":\"false\"}").globalProxy);
  assertTrue(RoutingOffer.parse("{\"FakeDNS\":\"true\"}").fakeEnabled);
  RoutingOffer dns=RoutingOffer.parse("{\"RemoteDNSType\":\"DoH\",\"RemoteDNSDomain\":\"https://dns.google/dns-query\",\"RemoteDNSIP\":\"8.8.8.8\"}");assertTrue(dns.remote.isEmpty());assertFalse(dns.issues.isEmpty());
 }
 @Test public void acceptsLiteralDohWithoutChangingCertificateHost()throws Exception{
  RoutingOffer r=RoutingOffer.parse("{\"RemoteDNSType\":\"DoH\",\"RemoteDNSDomain\":\"https://1.1.1.1/dns-query\",\"RemoteDNSIP\":\"1.1.1.1\"}");
  assertEquals("https://1.1.1.1:443/dns-query",r.remote);
 }
 @Test public void embeddedOfferIsPassiveAndSanitized()throws Exception{
  Subscription.Result result=Subscription.decodeResult(P+"\nincy://routing/onadd/"+encoded(JSON),Collections.emptyMap(),null);
  assertEquals(1,result.profiles.size());assertEquals(P,result.profiles.get(0).raw);
  assertTrue(result.metadata.routingOffered);assertNotNull(result.metadata.offer);
  JSONObject receipt=result.metadata.receipt(result,1,1000);
  assertNotNull(receipt.optJSONObject("routingOffer"));
  assertFalse(receipt.toString().contains("token-secret"));assertFalse(receipt.toString().contains(encoded(JSON)));
  assertEquals("Sample",RoutingOffer.deserialize(receipt.getJSONObject("routingOffer")).name);
 }
 @Test public void headerPriorityAndAmbiguityFailClosed()throws Exception{
  Map<String,List<String>> h=new HashMap<>();h.put("ROUTING",Arrays.asList(encoded(JSON)));
  Subscription.Result result=Subscription.decodeResult("#routing: "+encoded("{\"Name\":\"Body\"}")+"\n"+P,h,null);
  assertEquals("Sample",result.metadata.offer.name);
  h.put("ROUTING",Arrays.asList(encoded(JSON),"off"));
  result=Subscription.decodeResult(P,h,null);
  assertNull(result.metadata.offer);assertTrue(result.metadata.routingOffered);
  assertNull(Subscription.decodeResult(P+"\n://routing/onadd/"+encoded(JSON)+"\n://routing/add/"+encoded(JSON),Collections.emptyMap(),null).metadata.offer);
 }
 @Test public void rejectsUnsafeSplitDnsCombination()throws Exception{
  RoutingOffer r=RoutingOffer.parse("{\"BlockIp\":[\"192.0.2.0/24\"],\"DirectSites\":[\"example.org\"],\"DomesticDNSType\":\"DoU\",\"DomesticDNSIP\":\"8.8.8.8\"}");
  try{r.draft(RoutingSettings.defaults(),DnsSettings.defaults(),ConnectionSettings.defaults(),EngineManager.XRAY);fail();}
  catch(IllegalArgumentException expected){}
 }
}
