package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class ScanNetworkTest {
 @Test public void networkIdentityChangesWithBootHandleOrTransport(){
  String a=ScanNetwork.fingerprint(10,123L,2);
  assertTrue(a.matches("[0-9a-f]{64}"));
  assertEquals(a,ScanNetwork.fingerprint(10,123L,2));
  assertNotEquals(a,ScanNetwork.fingerprint(11,123L,2));
  assertNotEquals(a,ScanNetwork.fingerprint(10,124L,2));
  assertNotEquals(a,ScanNetwork.fingerprint(10,123L,1));
  assertFalse(ScanNetwork.matches("",""));assertEquals("",ScanNetwork.fingerprint(-1,123L,2));
 }
 @Test public void networkChangeInvalidatesMeasurementsButKeepsRemovalHistory()throws Exception{
  ScanCheckpoint c=new ScanCheckpoint("qa",EngineManager.XRAY,2,3000,false,true);
  String a=ScanNetwork.fingerprint(10,123L,2),b=ScanNetwork.fingerprint(10,124L,1);
  String good=ProfileList.identity(Profile.parse("socks://192.0.2.1:1080#A"));
  String bad=ProfileList.identity(Profile.parse("socks://192.0.2.2:1080#B"));
  c.bindNetwork(a);
  c.record(good,new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,10,5,""),100);
  c.record(bad,new ScanPolicy.Result(ScanPolicy.Verdict.SLOW,10,0.1,""),100);
  c.markRemoved(bad);
  c=ScanCheckpoint.parse(c.serialize());assertTrue(c.networkMatches(a));assertTrue(c.good(good,100));
  c.bindNetwork(a);assertTrue(c.good(good,100));
  c.bindNetwork(b);assertFalse(c.good(good,100));assertEquals(1,c.removed());assertTrue(c.networkMatches(b));
 }
 @Test public void legacyNetworkCannotAuthorizeReuse()throws Exception{
  ScanCheckpoint c=new ScanCheckpoint("qa",EngineManager.XRAY,2,3000,false);
  assertFalse(c.networkMatches(""));assertFalse(ScanCheckpoint.parse(c.serialize()).networkMatches(""));
 }
}
