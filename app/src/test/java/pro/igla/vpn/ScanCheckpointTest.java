package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import static org.junit.Assert.*;

public class ScanCheckpointTest {
 private static final long NOW=100000000L;
 private static final Profile A=Profile.parse("socks://192.0.2.1:1080#One"),B=Profile.parse("socks://192.0.2.2:1080#Two");
 private static final String ID=ProfileList.identity(A);
 private static final ScanPolicy.Result GOOD=new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,21,12.5,"secret-token",true);
 private static ScanCheckpoint checkpoint(){return new ScanCheckpoint("revision",EngineManager.XRAY,2,3000,false);}
 @Test public void roundTripWithoutCredentials()throws Exception{
  ScanCheckpoint c=checkpoint();c.record(ID,GOOD,NOW);
  String json=c.serialize();assertFalse(json.contains(A.raw));assertFalse(json.contains("secret-token"));
  ScanCheckpoint r=ScanCheckpoint.parse(json);
  assertTrue(r.matches("revision",EngineManager.XRAY,2,3000,false));assertTrue(r.good(ID,NOW));
  assertEquals(21,r.entry(ID).result.ms);assertEquals(12.5,r.entry(ID).result.mbps,0.0);
 }
 @Test public void resumeOnlyFreshCompatibleResults(){
  ScanCheckpoint c=checkpoint();c.record(ID,GOOD,NOW);
  assertTrue(c.good(ID,NOW+ScanCheckpoint.MAX_AGE-1));
  assertFalse(c.good(ID,NOW+ScanCheckpoint.MAX_AGE));assertFalse(c.good(ID,NOW-1));
  assertFalse(c.matches("new",EngineManager.XRAY,2,3000,false));
  assertFalse(c.matches("revision",EngineManager.SING,2,3000,false));
  assertFalse(c.matches("revision",EngineManager.XRAY,3,3000,false));
  assertFalse(c.matches("revision",EngineManager.XRAY,2,3001,false));
  assertFalse(c.matches("revision",EngineManager.XRAY,2,3000,true));
 }
 @Test public void incompleteIsRetriedButCompletedNegativeIsReused(){
  ScanCheckpoint c=checkpoint();c.record(ID,new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"local",false),NOW);
  assertFalse(c.fresh(ID,NOW));
  c.record(ID,new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"negative",true),NOW);
  assertTrue(c.fresh(ID,NOW));assertFalse(c.good(ID,NOW));
 }
 @Test public void identitySurvivesRenameAndReorderButNotEdit(){
  ScanCheckpoint c=checkpoint();c.record(ID,GOOD,NOW);
  Profile renamed=Profile.parse("socks://192.0.2.1:1080#Renamed"),changed=Profile.parse("socks://192.0.2.1:1081#One");
  assertEquals(ID,ProfileList.identity(renamed));
  assertEquals(1,c.completed(Arrays.asList(B,renamed),NOW).size());
  assertEquals(0,c.completed(Arrays.asList(B,changed),NOW).size());
  c.retain(Arrays.asList(B,changed),NOW);assertNull(c.entry(ID));
 }
 @Test public void recordRollbackRestoresPrevious(){
  ScanCheckpoint c=checkpoint();c.record(ID,GOOD,NOW);
  ScanCheckpoint.Entry old=c.record(ID,new ScanPolicy.Result(ScanPolicy.Verdict.SLOW,22,0.1,"",true),NOW+1);
  assertFalse(c.good(ID,NOW+1));c.restore(ID,old);assertTrue(c.good(ID,NOW+1));
  c.remove(ID);assertNull(c.entry(ID));
 }
 @Test public void rejectsDuplicateAndInvalidRows()throws Exception{
  ScanCheckpoint c=checkpoint();c.record(ID,GOOD,NOW);JSONObject json=new JSONObject(c.serialize());
  JSONArray rows=json.getJSONArray("results");rows.put(rows.getJSONObject(0));
  try{ScanCheckpoint.parse(json.toString());fail();}catch(IllegalArgumentException expected){}
  try{c.record("not-a-hash",GOOD,NOW);fail();}catch(IllegalArgumentException expected){}
  try{c.record(ID,new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,1,Double.NaN,""),NOW);fail();}catch(IllegalArgumentException expected){}
 }
    @Test public void scopedCheckpointRetainsOutsideResultsWithoutCountingThem() throws Exception {
        ScanCheckpoint old=new ScanCheckpoint("test",EngineManager.AUTO,2,3000,false);
        String a=String.format("%064d",1), b=String.format("%064d",2);
        old.record(a,ScanPolicy.speed(100,5,2,"VPN"),100);
        old.record(b,ScanPolicy.speed(200,5,2,"VPN").withoutByeDpi(true),100);
        ScanCheckpoint next=new ScanCheckpoint("test",EngineManager.AUTO,2,3000,false);
        next.setScope(java.util.Collections.singleton(a));next.preserveOutside(old,101);
        ScanCheckpoint restored=ScanCheckpoint.parse(next.serialize());
        assertTrue(restored.includes(a));assertFalse(restored.includes(b));assertNull(restored.entry(a));
        assertTrue(restored.entry(b).result.udpOnly());
    }
}
