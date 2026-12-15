package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import static org.junit.Assert.*;

public class ScanPayloadTest {
 static final long NOW=100000000L;
 static final String A=ProfileList.identity(Profile.parse("socks://192.0.2.1:1080#A"));
 static final String B=ProfileList.identity(Profile.parse("socks://192.0.2.2:1080#B"));
 static ScanPolicy.Result good(long bytes){return new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,30,10,"",true,bytes);}
 static ScanCheckpoint checkpoint(){return new ScanCheckpoint("qa",EngineManager.XRAY,2,3000,false,true);}
 @Test public void partialAttemptsAndBothCoresCountOnce(){
  ScanPayload m=new ScanPayload();m.accept(32768);m.accept(262144);m.accept(262144);
  assertEquals(557056,m.seal());m.accept(8192);assertEquals(0,m.seal());
 }
 @Test public void durableTotalSurvivesPruneExpiryNetworkAndResume()throws Exception{
  ScanCheckpoint c=checkpoint();String n=ScanNetwork.fingerprint(1,123,1);c.bindNetwork(n);
  c.record(A,good(294912),NOW);c.accountBytes(294912);
  c.record(B,new ScanPolicy.Result(ScanPolicy.Verdict.SLOW,50,0.01,"",true,262144),NOW);
  c.accountBytes(262144);c.markRemoved(B);c.accountBytes(8192);
  c=ScanCheckpoint.parse(c.serialize());assertEquals(565248,c.payloadBytes());assertEquals(1,c.removed());
  assertEquals(294912,c.entry(A).result.downloadedBytes);assertNull(c.entry(B));
  c.retain(Collections.emptyList(),NOW+ScanCheckpoint.MAX_AGE);c.bindNetwork(ScanNetwork.fingerprint(1,124,2));
  assertEquals(565248,c.payloadBytes());assertEquals(1,c.removed());assertNull(c.entry(A));
 }
 @Test public void rollbackAndRepeatedMeasurement(){
  ScanCheckpoint c=checkpoint();c.record(A,good(100),NOW);c.accountBytes(100);
  ScanCheckpoint.Entry old=c.record(A,good(200),NOW+1);c.accountBytes(200);
  assertEquals(300,c.payloadBytes());c.restore(A,old);c.restoreBytes(100);
  assertEquals(100,c.entry(A).result.downloadedBytes);assertEquals(100,c.payloadBytes());
 }
 @Test public void invalidAndLegacyPayload()throws Exception{
  ScanCheckpoint c=checkpoint();c.record(A,good(100),NOW);c.accountBytes(100);
  JSONObject root=new JSONObject(c.serialize());root.put("payloadBytes",99);
  try{ScanCheckpoint.parse(root.toString());fail();}catch(IllegalArgumentException expected){}
  root.remove("payloadBytes");root.getJSONArray("results").getJSONObject(0).remove("payloadBytes");
  ScanCheckpoint legacy=ScanCheckpoint.parse(root.toString());assertEquals(0,legacy.payloadBytes());
  try{c.accountBytes(-1);fail();}catch(IllegalArgumentException expected){}
  try{c.accountBytes(Long.MAX_VALUE);fail();}catch(ArithmeticException expected){}
 }
 @Test public void boundedAndIncompleteRecordsRemainRetryable()throws Exception{
  ScanCheckpoint c=checkpoint();
  c.record(A,new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,30,-1,"",false,32768),NOW);c.accountBytes(32768);
  assertFalse(c.fresh(A,NOW));assertEquals(32768,c.payloadBytes());
  try{ScanCheckpoint.parse(String.join("",Collections.nCopies(ScanCheckpoint.MAX_JSON+1,"x")));fail();}catch(IllegalArgumentException expected){}
 }
}
