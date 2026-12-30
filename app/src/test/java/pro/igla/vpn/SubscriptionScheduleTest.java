package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import okhttp3.*;
import static org.junit.Assert.*;

public class SubscriptionScheduleTest {
 private static final long H=SubscriptionSchedule.HOUR;
 private static final String P="socks://192.0.2.1:1080#QA",Q="socks://192.0.2.2:1080#New";
 private static SubscriptionSources.Entry entry(String name,String interval,long now){
  Subscription.Result result=Subscription.decodeResult("#profile-update-interval: "+interval+"\n"+P,Collections.emptyMap(),"https://example.org/"+name);
  return SubscriptionSources.plan(null,"encrypted",result,now).entry;
 }
 @Test public void defaultsAndMigrationStayOff()throws Exception{
  SubscriptionSources.Entry e=entry("old","12",H);
  assertFalse(e.schedule.enabled());assertEquals(12,e.schedule.providerHours);
  JSONObject old=e.serialize();old.remove("schedule");
  SubscriptionSources.Entry restored=SubscriptionSources.Entry.parse(old);
  assertFalse(restored.schedule.enabled());assertEquals(0,restored.schedule.choiceHours);
 }
 @Test public void providerCannotEnableWithoutConsent(){
  SubscriptionSchedule s=SubscriptionSchedule.defaults().succeeded(24,H);
  assertFalse(s.enabled());
  for(int interval:new int[]{-1,1,24})try{s.configure(interval,true,false,H,H);fail();}catch(IllegalArgumentException expected){}
  assertFalse(s.configure(0,true,false,H,H).enabled());
 }
 @Test public void followsProviderButPreservesExplicitOverride(){
  SubscriptionSchedule base=SubscriptionSchedule.defaults().succeeded(12,H);
  SubscriptionSchedule follow=base.configure(-1,true,true,H,H);
  assertEquals(12,follow.hours());assertFalse(follow.due(12*H));assertTrue(follow.due(13*H));
  assertEquals(6,follow.succeeded(6,20*H).hours());
  assertFalse(follow.succeeded(0,20*H).enabled());
  SubscriptionSchedule fixed=base.configure(24,false,true,H,H).succeeded(1,2*H);
  assertEquals(24,fixed.hours());assertEquals(1,fixed.providerHours);assertEquals(26*H,fixed.nextAttemptAt);
  assertFalse(fixed.wifiOnly);
 }
 @Test public void boundedExponentialBackoffAndSuccessReset(){
  SubscriptionSchedule s=SubscriptionSchedule.defaults().configure(24,true,true,0,0);
  for(long minutes:new long[]{30,60,120,240,360,360,360}){
   s=s.failed(100*H);
   assertEquals(100*H+minutes*60000,s.nextAttemptAt);
  }
  assertEquals(7,s.failures);
  s=s.succeeded(12,101*H);assertEquals(0,s.failures);assertEquals(125*H,s.nextAttemptAt);
 }
 @Test public void independentDueOrdering(){
  SubscriptionSources.Entry a=entry("a","12",H),b=entry("b","24",H),off=entry("off","1",H);
  a=a.withSchedule(a.schedule.configure(2,true,true,H,H));
  b=b.withSchedule(b.schedule.configure(1,false,true,H,H));
  List<SubscriptionSources.Entry> list=Arrays.asList(a,off,b);
  assertTrue(SubscriptionSources.due(list,H).isEmpty());
  assertEquals(Arrays.asList(b),SubscriptionSources.due(list,2*H));
  assertEquals(Arrays.asList(b,a),SubscriptionSources.due(list,3*H));
 }
 @Test public void persistedPolicyPreservesMembershipAndLocalOverride()throws Exception{
  String url="https://example.org/source";
  SubscriptionSources.Entry first=entry("source","12",H);
  first=first.withSchedule(first.schedule.configure(48,true,true,H,H));
  SubscriptionSources.Entry failed=first.withSchedule(first.schedule.failed(2*H));
  assertEquals(first.members,failed.members);assertEquals(first.updatedAt,failed.updatedAt);
  SubscriptionSources.Entry saved=SubscriptionSources.find(SubscriptionSources.read(SubscriptionSources.write(Collections.emptyList(),failed,null)),failed.id);
  assertEquals(1,saved.schedule.failures);assertEquals(48,saved.schedule.hours());assertTrue(saved.schedule.wifiOnly);
  Subscription.Result r=Subscription.decodeResult("#profile-update-interval: 1\n"+P+"\n"+Q,Collections.emptyMap(),url);
  SubscriptionSources.Plan plan=SubscriptionSources.plan(saved,saved.cipher,r,3*H);
  assertEquals(1,plan.candidates.size());assertEquals(48,plan.entry.schedule.hours());
  assertEquals(1,plan.entry.schedule.providerHours);assertEquals(0,plan.entry.schedule.failures);
  assertEquals(51*H,plan.entry.schedule.nextAttemptAt);
 }
 @Test public void cancellationStopsAttachedCallAndRejectsLateAttachment()throws Exception{
  OkHttpClient client=new OkHttpClient();
  Call call=client.newCall(new Request.Builder().url("https://example.org/").build());
  Subscription.Cancellation c=new Subscription.Cancellation();
  c.attach(call);c.cancel();assertTrue(call.isCanceled());
  Call later=client.newCall(new Request.Builder().url("https://example.org/").build());
  try{c.attach(later);fail();}catch(java.io.IOException expected){}
  assertTrue(later.isCanceled());
 }
 @Test public void cancelledFetchNeverDials()throws Exception{
  Subscription.Cancellation c=new Subscription.Cancellation();c.cancel();
  OkHttpClient client=new OkHttpClient.Builder().addInterceptor(chain->{throw new AssertionError("Cancelled call must not dial");}).build();
  String url="https://example.org/sub";
  try{Subscription.fetchWithClient(url,Subscription.validateUrl(url),client,c);fail();}
  catch(java.io.IOException expected){assertEquals("Cancelled",expected.getMessage());}
 }
}
