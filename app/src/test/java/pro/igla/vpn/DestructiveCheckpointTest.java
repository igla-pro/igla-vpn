package pro.igla.vpn;
import org.junit.Test;
import org.json.JSONObject;
import static org.junit.Assert.*;

public class DestructiveCheckpointTest {
 private static final long NOW=100000000L;
 private static final String ID=ProfileList.identity(Profile.parse("socks://192.0.2.1:1080#QA"));
 private static final ScanPolicy.Result BAD=new ScanPolicy.Result(ScanPolicy.Verdict.SLOW,20,0.01,"",true);
 private static ScanCheckpoint c(boolean prune){return new ScanCheckpoint("r",EngineManager.XRAY,2,3000,false,prune);}
 @Test public void modeAndRemovedCountPersist()throws Exception{
  ScanCheckpoint c=c(true);c.record(ID,BAD,NOW);c.markRemoved(ID);
  ScanCheckpoint r=ScanCheckpoint.parse(c.serialize());
  assertTrue(r.deleteBad);assertEquals(1,r.removed());assertNull(r.entry(ID));assertFalse(r.fresh(ID,NOW));
  assertTrue(r.matches("r",EngineManager.XRAY,2,3000,false,true));
  assertFalse(r.matches("r",EngineManager.XRAY,2,3000,false,false));
 }
 @Test public void failedCommitRestoresCountAndPriorResult(){
  ScanCheckpoint c=c(true);
  ScanCheckpoint.Entry old=c.record(ID,BAD,NOW);c.markRemoved(ID);
  c.rollbackRemoval(ID,old,0);assertEquals(0,c.removed());assertNull(c.entry(ID));
 }
 @Test public void cannotPruneGoodIncompleteOrNonDestructive(){
  for(ScanPolicy.Result r:new ScanPolicy.Result[]{new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,20,10,""),new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"",false)}){
   ScanCheckpoint c=c(true);c.record(ID,r,NOW);try{c.markRemoved(ID);fail();}catch(IllegalStateException expected){}
   assertEquals(0,c.removed());assertNotNull(c.entry(ID));
  }
  ScanCheckpoint c=c(false);c.record(ID,BAD,NOW);try{c.markRemoved(ID);fail();}catch(IllegalStateException expected){}
 }
 @Test public void oldCheckpointMigratesNonDestructively()throws Exception{
  JSONObject j=new JSONObject(c(false).serialize());j.remove("deleteBad");j.remove("removed");
  ScanCheckpoint r=ScanCheckpoint.parse(j.toString());assertFalse(r.deleteBad);assertEquals(0,r.removed());
 }
}
