package pro.igla.vpn;
import java.util.*;
import org.json.*;

/** Local durable scan checkpoint. Stores hashed identities, not raw profiles. */
final class ScanCheckpoint {
 static final String KEY="scan_checkpoint_v1";
 static final long MAX_AGE=86400000L;
 static final int MAX_RESULTS=20000,MAX_JSON=8*1024*1024;
 final String revision,engine;
 private String network="";
 String byeDpiPreset="";
 String settingsSignature="";
 boolean settingsMatch(String actual){return !settingsSignature.isEmpty()&&settingsSignature.equals(actual);}
 final double minimum;
 final long maxPing;
 final boolean throughTun,deleteBad,byeDpi;
 final ScanTimeouts timeouts;
 private Set<String> scope; // null only for legacy/unscoped scans
 void setScope(Collection<String> ids){scope=ids==null?null:new LinkedHashSet<>(ids);}
 Set<String> scope(){return scope==null?null:Collections.unmodifiableSet(scope);}
 boolean includes(String id){return scope==null||scope.contains(id);}
 List<Profile> targets(List<Profile> profiles){return scope==null?profiles:ProfileList.verified(profiles,scope);}
 void preserveOutside(ScanCheckpoint previous,long now){
  for(Map.Entry<String,Entry> e:previous.entries.entrySet())if(!includes(e.getKey())&&e.getValue().recent(now)){entries.put(e.getKey(),e.getValue());accountBytes(e.getValue().result.downloadedBytes);}
 }
 private int removed;
 private long payloadBytes;
 private final Map<String,Entry> entries=new LinkedHashMap<>();
 static final class Entry {
  final long time;final ScanPolicy.Result result;
  Entry(long t,ScanPolicy.Result r){time=t;result=r;}
  boolean recent(long now){return time>0&&now>=time&&now-time<MAX_AGE;}
 }
 ScanCheckpoint(String revision,String engine,double minimum,long ping,boolean tun){this(revision,engine,minimum,ping,tun,false);}
 ScanCheckpoint(String revision,String engine,double minimum,long ping,boolean tun,boolean deleteBad){this(revision,engine,minimum,ping,tun,deleteBad,ScanTimeouts.DEFAULT);}
 ScanCheckpoint(String revision,String engine,double minimum,long ping,boolean tun,boolean deleteBad,ScanTimeouts timeouts){this(revision,engine,minimum,ping,tun,deleteBad,timeouts,false);}
 ScanCheckpoint(String revision,String engine,double minimum,long ping,boolean tun,boolean deleteBad,ScanTimeouts timeouts,boolean byeDpi){
  if(revision==null||revision.isEmpty()||revision.length()>128||
     !Arrays.asList(EngineManager.AUTO,EngineManager.XRAY,EngineManager.SING).contains(engine)||
     !Double.isFinite(minimum)||minimum<0.1||minimum>1000||ping<1||ping>60000)throw new IllegalArgumentException("Invalid checkpoint");
  this.revision=revision;this.engine=engine;this.minimum=minimum;maxPing=ping;throughTun=tun;this.deleteBad=deleteBad;this.byeDpi=byeDpi;this.timeouts=Objects.requireNonNull(timeouts);
 }
 boolean compatible(String rev,String mode){return revision.equals(rev)&&engine.equals(mode);}
 boolean matches(String rev,String mode,double speed,long ping,boolean tun){return compatible(rev,mode)&&Double.compare(minimum,speed)==0&&maxPing==ping&&throughTun==tun;}
 boolean matches(String rev,String mode,double speed,long ping,boolean tun,boolean prune){return deleteBad==prune&&matches(rev,mode,speed,ping,tun);}
 boolean matches(String rev,String mode,double speed,long ping,boolean tun,boolean prune,ScanTimeouts limits){return timeouts.same(limits)&&matches(rev,mode,speed,ping,tun,prune);}
 boolean matches(String rev,String mode,double speed,long ping,boolean tun,boolean prune,ScanTimeouts limits,boolean bye){return byeDpi==bye&&matches(rev,mode,speed,ping,tun,prune,limits);}
 int removed(){return removed;}
 long payloadBytes(){return payloadBytes;}
 void accountBytes(long bytes){if(bytes<0)throw new IllegalArgumentException("Negative payload");payloadBytes=Math.addExact(payloadBytes,bytes);}
 void restoreBytes(long bytes){if(bytes<0)throw new IllegalArgumentException("Negative payload");payloadBytes=bytes;}
 String network(){return network;}
 boolean networkMatches(String actual){return ScanNetwork.matches(network,actual);}
 void bindNetwork(String actual){
  if(actual==null||!actual.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Network identity unavailable");
  if(!networkMatches(actual)){entries.clear();network=actual;}
 }
 void markRemoved(String id){
  if(!deleteBad||removed==Integer.MAX_VALUE||!entries.containsKey(id)||!entries.get(id).result.unsuitable())throw new IllegalStateException("Invalid removal");
  entries.remove(id);removed++;
 }
 void rollbackRemoval(String id,Entry old,int previousCount){restore(id,old);removed=previousCount;}
 Entry record(String id,ScanPolicy.Result r,long now){
  if(id==null||!id.matches("[0-9a-f]{64}")||now<=0||r==null||r.ms< -1||!Double.isFinite(r.mbps)||r.mbps< -1||
     (!entries.containsKey(id)&&entries.size()>=MAX_RESULTS))throw new IllegalArgumentException("Invalid measurement");
  return entries.put(id,new Entry(now,new ScanPolicy.Result(r.verdict,r.ms,r.mbps,r.byeDpiUsed()?"VPN + ByeDPI · Сохранённый результат":r.udpOnly()?"VPN · UDP без ByeDPI · Сохранённый результат":"Сохранённый результат",r.measurementCompleted,r.downloadedBytes)));
 }
 void restore(String id,Entry old){if(old==null)entries.remove(id);else entries.put(id,old);}
 void remove(String id){entries.remove(id);}
 Entry entry(String id){return entries.get(id);}
 boolean fresh(String id,long now){
  Entry e=entries.get(id);
  return e!=null&&e.recent(now)&&(e.result.verdict!=ScanPolicy.Verdict.UNKNOWN||e.result.measurementCompleted);
 }
 boolean good(String id,long now){return fresh(id,now)&&entries.get(id).result.verdict==ScanPolicy.Verdict.GOOD;}
 void retain(List<Profile> profiles,long now){
  Set<String> live=new HashSet<>();for(int i=0;i<profiles.size();i++)live.add(ProfileList.identityAt(profiles,i));
  entries.entrySet().removeIf(e->!live.contains(e.getKey())||!e.getValue().recent(now));
 }
 Map<String,ScanPolicy.Result> completed(List<Profile> profiles,long now){
  Map<String,ScanPolicy.Result> map=new HashMap<>();
  for(int i=0;i<profiles.size();i++){String id=ProfileList.identityAt(profiles,i);if(fresh(id,now))map.put(id,entries.get(id).result);}
  return Collections.unmodifiableMap(map);
 }
 int count(List<Profile> profiles,long now){return completed(profiles,now).size();}
 String serialize()throws JSONException{
  JSONArray rows=new JSONArray();
  for(Map.Entry<String,Entry> item:entries.entrySet()){
   Entry e=item.getValue();ScanPolicy.Result r=e.result;
   rows.put(new JSONObject().put("id",item.getKey()).put("time",e.time).put("verdict",r.verdict.name()).put("ms",r.ms).put("mbps",r.mbps).put("complete",r.measurementCompleted).put("payloadBytes",r.downloadedBytes).put("byeDpi",r.byeDpiUsed()).put("udpOnly",r.udpOnly()));
  }
  JSONObject root=new JSONObject().put("schema",1).put("revision",revision).put("engine",engine).put("minimum",minimum)
   .put("maxPing",maxPing).put("scanHttps",timeouts.https).put("scanSpeed",timeouts.speed).put("throughTun",throughTun).put("byeDpi",byeDpi).put("byeDpiPreset",byeDpiPreset).put("settingsSignature",settingsSignature).put("network",network).put("deleteBad",deleteBad).put("removed",removed).put("payloadBytes",payloadBytes).put("results",rows);
  if(scope!=null)root.put("scope",new JSONArray(scope));
  String s=root.toString();
  if(s.length()>MAX_JSON)throw new IllegalArgumentException("Checkpoint too large");return s;
 }
 static ScanCheckpoint parse(String raw)throws JSONException{
  if(raw==null)return null;
  if(raw.length()>MAX_JSON)throw new IllegalArgumentException("Checkpoint too large");
  JSONObject root=new JSONObject(raw);
  if(root.getInt("schema")!=1)throw new IllegalArgumentException("Checkpoint version");
  ScanCheckpoint c=new ScanCheckpoint(root.getString("revision"),root.getString("engine"),root.getDouble("minimum"),root.getLong("maxPing"),root.getBoolean("throughTun"),root.optBoolean("deleteBad",false),new ScanTimeouts(root.optInt("scanHttps",ScanTimeouts.DEFAULT.https),root.optInt("scanSpeed",ScanTimeouts.DEFAULT.speed)),root.optBoolean("byeDpi",false));
  if(root.has("scope")){JSONArray ids=root.getJSONArray("scope");if(ids.length()>MAX_RESULTS)throw new IllegalArgumentException("Invalid scope");Set<String> scope=new LinkedHashSet<>();for(int i=0;i<ids.length();i++){String id=ids.getString(i);if(!id.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Invalid scope");scope.add(id);}c.setScope(scope);}
  c.byeDpiPreset=root.optString("byeDpiPreset","");
  c.settingsSignature=root.optString("settingsSignature","");
  if(!c.settingsSignature.isEmpty()&&!c.settingsSignature.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Invalid scan settings signature");
  ByeDpiPresets.selected(c.byeDpiPreset);
  c.network=root.optString("network","");
  if(!c.network.isEmpty()&&!c.network.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Invalid network identity");
  c.removed=root.optInt("removed",0);
  if(c.removed<0||(!c.deleteBad&&c.removed!=0))throw new IllegalArgumentException("Invalid removal count");
  c.payloadBytes=root.optLong("payloadBytes",0);
  if(c.payloadBytes<0)throw new IllegalArgumentException("Negative payload total");
  long liveBytes=0;
  JSONArray rows=root.getJSONArray("results");
  if(rows.length()>MAX_RESULTS)throw new IllegalArgumentException("Checkpoint too large");
  for(int i=0;i<rows.length();i++){
   JSONObject row=rows.getJSONObject(i);String id=row.getString("id");
   if(c.entries.containsKey(id))throw new IllegalArgumentException("Duplicate checkpoint ID");
   c.record(id,new ScanPolicy.Result(ScanPolicy.Verdict.valueOf(row.getString("verdict")),row.getLong("ms"),row.getDouble("mbps"),row.optBoolean("byeDpi",false)?"VPN + ByeDPI":row.optBoolean("udpOnly",false)?"VPN · UDP без ByeDPI":"",row.getBoolean("complete"),row.optLong("payloadBytes",0)),row.getLong("time"));
   liveBytes=Math.addExact(liveBytes,c.entry(id).result.downloadedBytes);
  }
  if(liveBytes>c.payloadBytes)throw new IllegalArgumentException("Invalid payload total");
  return c;
 }
}

