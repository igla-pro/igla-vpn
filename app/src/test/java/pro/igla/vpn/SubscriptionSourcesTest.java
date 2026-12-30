package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import java.net.*;
import java.io.*;
import okhttp3.*;
import static org.junit.Assert.*;

public class SubscriptionSourcesTest{
 private static final String URL="https://example.org/sub?token=synthetic";
 private static final String A="socks://192.0.2.1:1080#A",B="socks://192.0.2.2:1080#B",C="socks://192.0.2.3:1080#C";
 private static Subscription.Result result(String raw){return Subscription.decodeResult(raw,Collections.emptyMap(),URL);}
 @Test public void membershipNeverPrunesOrResurrects()throws Exception{
  SubscriptionSources.Plan first=SubscriptionSources.plan(null,"encrypted",result(A+"\n"+B),1);
  assertEquals(2,first.candidates.size());
  SubscriptionSources.Plan second=SubscriptionSources.plan(first.entry,"encrypted",result(B+"\n"+C),2);
  assertEquals(1,second.candidates.size());assertEquals(C,second.candidates.get(0).raw);
  assertEquals(3,second.entry.seen.size());assertEquals(2,second.entry.members.size());
  SubscriptionSources.Plan third=SubscriptionSources.plan(second.entry,"encrypted",result(A+"\n"+C),3);
  assertTrue(third.candidates.isEmpty());
  List<Profile> existing=Subscription.decode(A);
  assertEquals(2,ProfileList.append(existing,second.candidates).size());
 }
 @Test public void allViewUnionsCurrentMembersAndExcludesOrphans(){
  List<Profile> pool=Subscription.decode(A+"\n"+B+"\n"+C);
  String a=ProfileList.identity(pool.get(0)),b=ProfileList.identity(pool.get(1)),c=ProfileList.identity(pool.get(2));
  Set<String> historical=new LinkedHashSet<>(Arrays.asList(a,b,c));
  SubscriptionSources.Entry first=new SubscriptionSources.Entry(SubscriptionSources.id(URL),"","First",historical,new LinkedHashSet<>(Arrays.asList(a,b)),0);
  SubscriptionSources.Entry second=new SubscriptionSources.Entry(SubscriptionSources.id("https://other.example.org/sub"),"","Second",historical,Collections.singleton(b),0);
  assertEquals(Arrays.asList(a,b),new ArrayList<>(SubscriptionSources.currentMembers(Arrays.asList(first,second))));
  assertEquals(2,SubscriptionSources.presentProfiles(pool,SubscriptionSources.currentMembers(Arrays.asList(first,second))).size());
  assertEquals(Collections.singletonList(pool.get(1)),SubscriptionSources.presentProfiles(pool,SubscriptionSources.currentMembers(Collections.singletonList(second))));
  assertTrue(SubscriptionSources.presentProfiles(pool,SubscriptionSources.currentMembers(Collections.emptyList())).isEmpty());
  assertEquals(3,pool.size());
 }
 @Test public void sourcesRoundTripAndRemove()throws Exception{
  SubscriptionSources.Plan plan=SubscriptionSources.plan(null,"encrypted",result("#profile-title: First\n"+A),1);
  String saved=SubscriptionSources.write(Collections.emptyList(),plan.entry,null);
  assertFalse(saved.contains(URL));assertFalse(saved.contains(A));
  List<SubscriptionSources.Entry> entries=SubscriptionSources.read(saved);
  assertEquals(4,entries.size());assertEquals(plan.entry.id,entries.get(3).id);
  for(int i=0;i<3;i++)assertTrue(SubscriptionSources.isSystem(entries.get(i).id));
  SubscriptionSources.Plan update=SubscriptionSources.plan(entries.get(3),"encrypted",result("#profile-title: Updated\n"+B),2);
  entries=SubscriptionSources.read(SubscriptionSources.write(entries,update.entry,null));
  assertEquals(4,entries.size());assertEquals("First",entries.get(3).title);
  assertEquals(2,entries.get(3).seen.size());
  List<SubscriptionSources.Entry> remaining=SubscriptionSources.read(SubscriptionSources.write(entries,null,update.entry.id));
  assertEquals(3,remaining.size());assertNull(SubscriptionSources.find(remaining,update.entry.id));
  for(SubscriptionSources.Entry e:remaining)assertTrue(SubscriptionSources.isSystem(e.id));
 }
 @Test public void refreshPreservesCustomTitleAndListOrder()throws Exception{
  SubscriptionSources.Entry first=SubscriptionSources.plan(null,"encrypted",result("#profile-title: First\n"+A),1).entry;
  SubscriptionSources.Entry second=new SubscriptionSources.Entry(SubscriptionSources.id("https://other.example.org/sub"),"","Local",Collections.emptySet(),Collections.emptySet(),0);
  SubscriptionSources.Entry renamed=new SubscriptionSources.Entry(first.id,first.cipher,"Custom",first.seen,first.members,first.updatedAt,first.schedule,first.type);
  List<SubscriptionSources.Entry> ordered=Arrays.asList(second,renamed);
  SubscriptionSources.Entry updated=SubscriptionSources.plan(renamed,"encrypted",result("#profile-title: Provider\n"+B),2).entry;
  List<SubscriptionSources.Entry> saved=SubscriptionSources.read(SubscriptionSources.write(ordered,updated,null));
  assertEquals(second.id,saved.get(3).id);
  assertEquals(first.id,saved.get(4).id);
  assertEquals("Custom",saved.get(4).title);
  assertEquals(2,saved.get(4).seen.size());
 }
 @Test public void rejectsWrongSourceAndEmptyPayload(){
  SubscriptionSources.Entry e=SubscriptionSources.plan(null,"encrypted",result(A),1).entry;
  try{SubscriptionSources.plan(e,"encrypted",Subscription.decodeResult(B,Collections.emptyMap(),"https://other.example.org/sub"),2);fail();}
  catch(IllegalArgumentException expected){}
  try{result("#profile-title: Empty");fail();}catch(IllegalArgumentException expected){}
  assertEquals(1,e.members.size());assertEquals(1,e.updatedAt);
 }
 @Test public void validatedDnsReturnsExactPublicAddresses()throws Exception{
  InetAddress publicIp=InetAddress.getByName("8.8.8.8");
  List<InetAddress> actual=Subscription.checkedAddresses("example.org",host->Arrays.asList(publicIp));
  assertSame(publicIp,actual.get(0));
  for(String blocked:new String[]{"127.0.0.1","10.0.0.1","100.64.1.1","192.0.2.1","198.51.100.1","203.0.113.1","fc00::1","2002::1","2001:db8::1"}){
   InetAddress ip=InetAddress.getByName(blocked);
   try{Subscription.checkedAddresses("example.org",host->Arrays.asList(publicIp,ip));fail(blocked);}
   catch(UnknownHostException expected){}
  }
  try{Subscription.checkedAddresses("example.org",host->Collections.emptyList());fail();}catch(UnknownHostException expected){}
 }
 private static Response response(Request request,int code,String body,String redirect){
  Response.Builder b=new Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(code).message("QA")
   .body(ResponseBody.create(MediaType.parse("text/plain"),body)).header("profile-title","Header title");
  if(redirect!=null)b.header("Location",redirect);
  return b.build();
 }
 @Test public void sameOriginTransportHeaderParsingAndNoCookies()throws Exception{
  java.util.concurrent.atomic.AtomicInteger hits=new java.util.concurrent.atomic.AtomicInteger();
  OkHttpClient client=new OkHttpClient.Builder().addInterceptor(chain->{
   Request req=chain.request();assertEquals("example.org",req.url().host());
   assertNull(req.header("Cookie"));assertNull(req.header("Authorization"));
   int n=hits.incrementAndGet();
   assertEquals(Subscription.userAgent(n>2),req.header("User-Agent"));
   if(n%2==1){assertEquals("/sub",req.url().encodedPath());return response(req,302,"","/next");}
   assertEquals("/next",req.url().encodedPath());return response(req,200,A,null);
  }).build();
  Subscription.Result result=Subscription.fetchWithClient(URL,Subscription.validateUrl(URL),client);
  assertEquals(4,hits.get());assertEquals("Header title",result.metadata.values.get("profile-title"));
  assertEquals(SubscriptionSources.id(URL),result.sourceId);assertEquals(1,result.profiles.size());
 }
 @Test public void crossOriginRedirectRejectedBeforeAnotherRequest()throws Exception{
  java.util.concurrent.atomic.AtomicInteger hits=new java.util.concurrent.atomic.AtomicInteger();
  OkHttpClient client=new OkHttpClient.Builder().addInterceptor(chain->{
   hits.incrementAndGet();return response(chain.request(),302,"","https://other.example.org/token");
  }).build();
  try{Subscription.fetchWithClient(URL,Subscription.validateUrl(URL),client);fail();}
  catch(IOException expected){assertEquals("Cross-origin redirect rejected",expected.getMessage());}
  assertEquals(1,hits.get());
 }
 @Test public void oversizeAndHttpFailureRejected()throws Exception{
  char[] large=new char[Subscription.LIMIT+1];Arrays.fill(large,'x');
  java.util.concurrent.atomic.AtomicInteger hits=new java.util.concurrent.atomic.AtomicInteger();
  OkHttpClient client=new OkHttpClient.Builder().addInterceptor(chain->{hits.incrementAndGet();return response(chain.request(),200,new String(large),null);}).build();
  try{Subscription.fetchWithClient(URL,Subscription.validateUrl(URL),client);fail();}
  catch(IOException expected){assertEquals("Subscription too large",expected.getMessage());}
  assertEquals(1,hits.get());hits.set(0);
  OkHttpClient error=new OkHttpClient.Builder().addInterceptor(chain->{hits.incrementAndGet();return response(chain.request(),403,"",null);}).build();
  try{Subscription.fetchWithClient(URL,Subscription.validateUrl(URL),error);fail();}
  catch(IOException expected){assertEquals("HTTP 403",expected.getMessage());}
  assertEquals(2,hits.get());
 }
 @Test public void mergesBothIdentitiesAndRecoversFromOneHttpFailure()throws Exception{
  OkHttpClient both=new OkHttpClient.Builder().addInterceptor(chain->{
   Request req=chain.request();boolean compat=Subscription.userAgent(true).equals(req.header("User-Agent"));
   return response(req,200,compat?A+"\n"+B:A,null);
  }).build();
  Subscription.Result combined=Subscription.fetchWithClient(URL,Subscription.validateUrl(URL),both);
  assertEquals(2,combined.profiles.size());assertEquals(A,combined.profiles.get(0).raw);assertEquals(B,combined.profiles.get(1).raw);
  for(boolean firstFails:new boolean[]{true,false}){
   OkHttpClient one=new OkHttpClient.Builder().addInterceptor(chain->{
    Request req=chain.request();boolean compat=Subscription.userAgent(true).equals(req.header("User-Agent"));
    return compat!=firstFails?response(req,403,"",null):response(req,200,A,null);
   }).build();
   assertEquals(A,Subscription.fetchWithClient(URL,Subscription.validateUrl(URL),one).profiles.get(0).raw);
  }
 }
 @Test public void rejectsUnsafeLiteralBeforeDial()throws Exception{
  OkHttpClient client=new OkHttpClient.Builder().addInterceptor(chain->{throw new AssertionError("must not dial");}).build();
  String local="https://127.0.0.1/sub";
  try{Subscription.fetchWithClient(local,Subscription.validateUrl(local),client);fail();}
  catch(IOException expected){assertEquals("Unsafe subscription address",expected.getMessage());}
  try{Subscription.validateUrl("https://0177.0.0.1/sub");fail();}
  catch(IOException expected){}
 }
}
