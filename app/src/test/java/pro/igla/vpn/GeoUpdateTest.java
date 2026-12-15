package pro.igla.vpn;
import org.junit.Test;
import org.junit.Rule;
import org.junit.rules.TemporaryFolder;
import org.json.*;
import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.Assert.*;

public class GeoUpdateTest {
 @Rule public TemporaryFolder temp=new TemporaryFolder();
 private static String url(String n){
  if(n.equals("geoip.dat"))return "https://github.com/v2fly/geoip/releases/download/202612050636/geoip.dat";
  if(n.equals("geosite.dat"))return "https://github.com/v2fly/domain-list-community/releases/download/20261215090911/dlc.dat";
  return "https://raw.githubusercontent.com/SagerNet/"+(n.startsWith("geoip-")?"sing-geoip":"sing-geosite")+"/0123456789012345678901234567890123456789/"+n;
 }
 private static byte[] data(String n,String suffix){return (n+":"+suffix).getBytes(StandardCharsets.UTF_8);}
 private static String hash(byte[] data)throws Exception{
  byte[] bytes=java.security.MessageDigest.getInstance("SHA-256").digest(data);
  StringBuilder b=new StringBuilder();for(byte v:bytes)b.append(String.format(Locale.ROOT,"%02x",v&255));return b.toString();
 }
 private static JSONObject json(long generation,String suffix)throws Exception{
  JSONArray assets=new JSONArray();
  for(String name:GeoStore.assetNames())assets.put(new JSONObject().put("name",name).put("url",url(name)).put("sha256",hash(data(name,suffix))));
  return new JSONObject().put("schema",1).put("generation",generation).put("assets",assets);
 }
 private static GeoCatalog catalog(long generation,String suffix)throws Exception{return GeoCatalog.parse(json(generation,suffix).toString());}
 private static GeoUpdateStore.Fetch fixture(String suffix){return (asset,dest)->Files.write(dest.toPath(),data(asset.name,suffix));}
 private static void publish(GeoUpdateStore.RunnableIO action)throws IOException{action.run();}
 private static final long G=GeoCatalog.MIN_GENERATION;
 @Test public void catalogRequiresCompletePinnedSources()throws Exception{
  GeoCatalog c=catalog(G,"a");assertEquals(13,c.assets.size());
  JSONObject j=json(G,"a");j.getJSONArray("assets").getJSONObject(0).put("url","https://example.org/geoip.dat");
  reject(j);
  j=json(G,"a");j.getJSONArray("assets").remove(0);reject(j);
  j=json(G,"a");j.getJSONArray("assets").getJSONObject(1).put("name","../geoip.dat");reject(j);
  j=json(G,"a");j.getJSONArray("assets").getJSONObject(1).put("sha256","bad");reject(j);
  assertFalse(GeoCatalog.transportAllowed(new java.net.URL("https://evil.example/a"),false));
  assertFalse(GeoCatalog.transportAllowed(new java.net.URL("http://github.com/a"),false));
  assertTrue(GeoCatalog.transportAllowed(new java.net.URL(GeoCatalog.URL),true));
 }
 private static void reject(JSONObject j)throws Exception{try{GeoCatalog.parse(j.toString());fail("invalid catalog");}catch(IOException expected){}}
 @Test public void firstInstallAndNoChange()throws Exception{
  File root=temp.newFolder();
  assertTrue(GeoUpdateStore.refresh(root,catalog(G,"a"),fixture("a"),GeoUpdateTest::publish));
  GeoStore.Snapshot s=GeoUpdateStore.open(root);assertNotNull(s);
  assertFalse(GeoUpdateStore.refresh(root,catalog(G,"a"),(a,d)->{throw new AssertionError("unchanged asset download");},GeoUpdateTest::publish));
  assertEquals(s.directory,GeoUpdateStore.open(root).directory);
  assertTrue(s.reference(RoutingSettings.parseRules("proxy geoip de").get(0),true).contains(s.directory.getName()));
 }
 @Test public void replacementRetainsPreviousAndReusesVerifiedFiles()throws Exception{
  File root=temp.newFolder();
  GeoUpdateStore.refresh(root,catalog(G,"a"),fixture("a"),GeoUpdateTest::publish);
  File old=GeoUpdateStore.open(root).directory;
  AtomicInteger fetched=new AtomicInteger();
  assertTrue(GeoUpdateStore.refresh(root,catalog(G+1,"a"),(a,d)->{fetched.incrementAndGet();fixture("a").asset(a,d);},GeoUpdateTest::publish));
  assertEquals(0,fetched.get());
  File next=GeoUpdateStore.open(root).directory;assertNotEquals(old,next);assertTrue(old.isDirectory());
  Files.write(new File(next,"geoip.dat").toPath(),new byte[]{1});
  assertEquals(old,GeoUpdateStore.open(root).directory);
 }
 @Test public void wrongHashAndCancellationDoNotPublish()throws Exception{
  File root=temp.newFolder();GeoUpdateStore.refresh(root,catalog(G,"a"),fixture("a"),GeoUpdateTest::publish);
  File old=GeoUpdateStore.open(root).directory;
  try{GeoUpdateStore.refresh(root,catalog(G+1,"b"),fixture("bad"),GeoUpdateTest::publish);fail();}catch(IOException expected){}
  assertEquals(old,GeoUpdateStore.open(root).directory);
  try{GeoUpdateStore.refresh(root,catalog(G+1,"b"),fixture("b"),action->{throw new IOException("cancelled");});fail();}catch(IOException expected){}
  assertEquals(old,GeoUpdateStore.open(root).directory);
 }
 @Test public void rejectsRollbackAndMutation()throws Exception{
  File root=temp.newFolder();GeoUpdateStore.refresh(root,catalog(G+1,"a"),fixture("a"),GeoUpdateTest::publish);
  for(GeoCatalog c:new GeoCatalog[]{catalog(G,"a"),catalog(G+1,"b")}){
   try{GeoUpdateStore.refresh(root,c,fixture("b"),GeoUpdateTest::publish);fail();}catch(IOException expected){}
  }
  assertNotNull(GeoUpdateStore.open(root));
 }
 @Test public void cleanupOnlyKeepsCurrentAndPrevious()throws Exception{
  File root=temp.newFolder();
  GeoUpdateStore.refresh(root,catalog(G,"a"),fixture("a"),GeoUpdateTest::publish);File first=GeoUpdateStore.open(root).directory;
  GeoUpdateStore.refresh(root,catalog(G+1,"b"),fixture("b"),GeoUpdateTest::publish);File second=GeoUpdateStore.open(root).directory;
  GeoUpdateStore.refresh(root,catalog(G+2,"c"),fixture("c"),GeoUpdateTest::publish);File third=GeoUpdateStore.open(root).directory;
  assertTrue(first.isDirectory());GeoUpdateStore.cleanup(root);
  assertFalse(first.exists());assertTrue(second.isDirectory());assertTrue(third.isDirectory());
 }
 @Test public void firstCheckIsDueNowAndLaterChecksRespectLastSuccess()throws Exception{
  GeoUpdatePolicy p=GeoUpdatePolicy.defaults().configure(24,true,true,100);
  assertEquals(100,p.schedule.nextAttemptAt);assertFalse(p.schedule.due(99));assertTrue(p.schedule.due(100));
  p=p.success(1000,false).configure(48,false,true,2000);
  assertEquals(1000+48*3600000L,p.schedule.nextAttemptAt);
  assertFalse(p.schedule.due(2000));assertFalse(p.schedule.wifiOnly);
  p=p.configure(0,true,false,3000);assertEquals(0,p.schedule.nextAttemptAt);
  assertFalse(p.schedule.due(Long.MAX_VALUE));
 }
 @Test public void scheduleRequiresConsentAndBacksOff()throws Exception{
  GeoUpdatePolicy p=GeoUpdatePolicy.defaults();assertFalse(p.schedule.enabled());
  try{p.configure(24,true,false,0);fail();}catch(IllegalArgumentException expected){}
  p=p.configure(24,true,true,100);assertTrue(p.schedule.due(100));
  GeoUpdatePolicy success=p.success(1000,true);assertEquals(1000+24*3600000L,success.schedule.nextAttemptAt);
  GeoUpdatePolicy failed=success.failure(2000);assertEquals(2000+1800000L,failed.schedule.nextAttemptAt);assertEquals(1000,failed.lastSuccess);
  GeoUpdatePolicy restored=GeoUpdatePolicy.parse(failed.serialize());assertEquals(p.revision,restored.revision);assertTrue(restored.schedule.wifiOnly);
  GeoUpdatePolicy off=restored.configure(0,true,false,3000);assertFalse(off.schedule.enabled());assertNotEquals(restored.revision,off.revision);
 }
}
