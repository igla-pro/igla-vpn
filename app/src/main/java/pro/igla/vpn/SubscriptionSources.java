package pro.igla.vpn;
import org.json.*;
import java.util.*;

/** Source registry stores encrypted URLs and stable hashed membership only. */
final class SubscriptionSources {
 static final String KEY="subscription_sources_v1";
 static final int MAX_SOURCES=64,MAX_IDS=40000,MAX_TOTAL_IDS=100000;
 static final String BUILTIN_ID=SubscriptionMetadata.hash("builtin:igla-vpn:v1"),BUILTIN_TITLE="Добавленные";
 static boolean isBuiltin(String id){return BUILTIN_ID.equals(id);}
 static final String ADDED_TITLE="Добавленные";
 static final String ADDED_PROXY_ID=SubscriptionMetadata.hash("builtin:added:proxy:v1"),ADDED_RELAY_ID=SubscriptionMetadata.hash("builtin:added:relay:v1");
 static final String ADDED_DNS_ID=SubscriptionMetadata.hash("builtin:added:dns:v1");
 static boolean isAdded(String id){return ADDED_PROXY_ID.equals(id)||ADDED_RELAY_ID.equals(id)||ADDED_DNS_ID.equals(id);}
 static boolean isSystem(String id){return isBuiltin(id)||isAdded(id);}
 static String addedId(NodeType type){
  if(NodeType.category(type)==NodeType.VPN)return BUILTIN_ID;
  if(type==NodeType.RELAY)return ADDED_RELAY_ID;
  if(type==NodeType.DNS)return ADDED_DNS_ID;
  throw new IllegalArgumentException("Нет системного списка для этого типа");
 }
 static String canonicalSource(String id){return ADDED_PROXY_ID.equals(id)?BUILTIN_ID:NodeType.PROXY.viewId.equals(id)?NodeType.VPN.viewId:id;}
 private static void ensureAdded(List<Entry> entries){
  for(NodeType type:new NodeType[]{NodeType.VPN,NodeType.RELAY,NodeType.DNS}){
   String id=addedId(type);
   if(find(entries,id)==null)entries.add(new Entry(id,"",ADDED_TITLE,Collections.emptySet(),Collections.emptySet(),0,SubscriptionSchedule.defaults(),type));
  }
  entries.sort(Comparator.comparingInt(e->isSystem(e.id)?0:1));
 }
 static long ordinaryCount(List<Entry> entries){return entries.stream().filter(e->!isSystem(e.id)).count();}
 static String id(String url){return SubscriptionMetadata.hash("url:"+url);}
 static final class Entry {
  final String id,cipher,title;
  final NodeType type;
  final Set<String> seen,members;
  final long updatedAt;
  final SubscriptionSchedule schedule;
  Entry(String id,String cipher,String title,Set<String> seen,Set<String> members,long updatedAt){
   this(id,cipher,title,seen,members,updatedAt,SubscriptionSchedule.defaults());
  }
  Entry(String id,String cipher,String title,Set<String> seen,Set<String> members,long updatedAt,SubscriptionSchedule schedule){
   this(id,cipher,title,seen,members,updatedAt,schedule,NodeType.VPN);
  }
  Entry(String id,String cipher,String title,Set<String> seen,Set<String> members,long updatedAt,SubscriptionSchedule schedule,NodeType type){
   if(!id.matches("[0-9a-f]{64}")||(cipher.isEmpty()&&schedule.choiceHours!=0)||cipher.length()>24000||title.length()>100||seen.size()>MAX_IDS||members.size()>MAX_IDS||!seen.containsAll(members))
    throw new IllegalArgumentException("Invalid subscription source");
   this.id=id;this.cipher=cipher;this.title=title;this.type=type;
   this.seen=Collections.unmodifiableSet(new LinkedHashSet<>(seen));
   this.members=Collections.unmodifiableSet(new LinkedHashSet<>(members));
   this.updatedAt=updatedAt;this.schedule=Objects.requireNonNull(schedule);
  }
  JSONObject serialize()throws JSONException{
   return new JSONObject().put("id",id).put("cipher",cipher).put("title",title).put("seen",new JSONArray(seen))
    .put("members",new JSONArray(members)).put("updatedAt",updatedAt).put("schedule",schedule.serialize()).put("type",type==null?JSONObject.NULL:type.name());
  }
  static Entry parse(JSONObject j)throws JSONException{
   return new Entry(j.getString("id"),j.getString("cipher"),j.getString("title"),ids(j.getJSONArray("seen")),ids(j.getJSONArray("members")),j.getLong("updatedAt"),SubscriptionSchedule.parse(j.optJSONObject("schedule")),j.isNull("type")?null:NodeType.valueOf(j.getString("type")));
  }
  boolean hasSource(){return !cipher.isEmpty();}
  Entry withSchedule(SubscriptionSchedule s){return new Entry(id,cipher,title,seen,members,updatedAt,s,type);}
  private static Set<String> ids(JSONArray a)throws JSONException{
   if(a.length()>MAX_IDS)throw new JSONException("Too many source members");
   Set<String> ids=new LinkedHashSet<>();
   for(int i=0;i<a.length();i++){String id=a.getString(i);if(!id.matches("[0-9a-f]{64}"))throw new JSONException("Invalid source member");ids.add(id);}
   return ids;
  }
 }
 static List<Entry> read(String raw)throws JSONException{
  JSONArray a=new JSONArray(raw);if(a.length()>MAX_SOURCES+4)throw new JSONException("Too many sources");
  List<Entry> result=new ArrayList<>();Set<String> ids=new HashSet<>();
  for(int i=0;i<a.length();i++){Entry e=Entry.parse(a.getJSONObject(i));if(!ids.add(e.id))throw new JSONException("Duplicate source");result.add(e);}
  if(ordinaryCount(result)>MAX_SOURCES)throw new JSONException("Too many sources");
  validateTotal(result);
  ensureAdded(result);
  return result;
 }
 private static void validateTotal(List<Entry> entries){
  long total=0;for(Entry e:entries)total+=(long)e.seen.size()+e.members.size();
  if(total>MAX_TOTAL_IDS)throw new IllegalArgumentException("Too many stored source members");
 }
 static List<SubscriptionSources.Entry> due(List<SubscriptionSources.Entry> entries,long now){
  List<SubscriptionSources.Entry> result=new ArrayList<>();
  for(SubscriptionSources.Entry e:entries)if(e.hasSource()&&e.schedule.due(now))result.add(e);
  result.sort(Comparator.comparingLong(e->e.schedule.nextAttemptAt));
  return result;
 }
 static Entry findTitle(List<Entry> entries,String title){return findTitle(entries,title,null);}
 static Entry findTitle(List<Entry> entries,String title,NodeType type){
  String key=ProfileList.groupKey(title);
  for(Entry e:entries)if((type==null||e.type==type)&&ProfileList.groupKey(e.title).equals(key))return e;
  return null;
 }
 /** The virtual All view is the union of current memberships, never historical seen IDs. */
 static Set<String> currentMembers(List<Entry> entries){
  Set<String> ids=new LinkedHashSet<>();
  for(Entry entry:entries)ids.addAll(entry.members);
  return ids;
 }
 static List<Profile> presentProfiles(List<Profile> pool,Set<String> members){
  List<Profile> result=new ArrayList<>();Set<String> remaining=new HashSet<>(members);
  for(int i=0;i<pool.size()&&!remaining.isEmpty();i++)
   if(remaining.remove(ProfileList.identityAt(pool,i)))result.add(pool.get(i));
  return result;
 }
 static Entry find(List<Entry> entries,String id){for(Entry e:entries)if(e.id.equals(id))return e;return null;}
 static String write(List<Entry> entries,Entry update,String remove)throws JSONException{
  if(isSystem(remove))throw new IllegalArgumentException("Системную подписку нельзя удалить");
  List<Entry> next=new ArrayList<>();boolean replaced=false;
  for(Entry e:entries)if(!e.id.equals(remove)){if(update!=null&&e.id.equals(update.id)){next.add(update);replaced=true;}else next.add(e);}
  if(update!=null&&!replaced)next.add(update);
  if(ordinaryCount(next)>MAX_SOURCES)throw new IllegalArgumentException("Too many subscription sources");
  ensureAdded(next);validateTotal(next);
  JSONArray a=new JSONArray();for(Entry e:next)a.put(e.serialize());return a.toString();
 }
 static final class Plan{
  final Entry entry;final List<Profile> candidates;
  Plan(Entry entry,List<Profile> candidates){this.entry=entry;this.candidates=Collections.unmodifiableList(candidates);}
 }
 /** Unnamed imports extend the chosen list without changing its source or schedule. */
 static Plan appendTo(Entry previous,Subscription.Result result,long now){
  if(previous.type!=NodeType.homogeneous(result.profiles))throw new IllegalArgumentException("Тип подписки не совпадает");
  // The system VPN list accepts manually added members without changing its remote source.
  Set<String> members=new LinkedHashSet<>(previous.members),seen=new LinkedHashSet<>(previous.seen);
  Set<String> imported=new LinkedHashSet<>();List<Profile> candidates=new ArrayList<>();
  for(Profile p:result.profiles){
   String id=ProfileList.identity(p);members.add(id);
   if(imported.add(id))candidates.add(p);
  }
  seen.addAll(members);
  return new Plan(new Entry(previous.id,previous.cipher,previous.title,seen,members,now,previous.schedule,previous.type),candidates);
 }
 static Plan plan(Entry previous,String cipher,Subscription.Result result,long now){
  return plan(previous,cipher,result,now,false);
 }
 /** An explicit import or manual refresh restores missing members; automatic refresh preserves deletions. */
 static Plan plan(Entry previous,String cipher,Subscription.Result result,long now,boolean explicitImport){
  if(previous!=null&&isAdded(previous.id))throw new IllegalArgumentException("У системной подписки нет внешнего источника");
  if(previous!=null&&!previous.id.equals(result.sourceId))throw new IllegalArgumentException("Subscription identity changed");
  NodeType type=previous==null?NodeType.homogeneous(result.profiles):previous.type;
  if(type==null)type=NodeType.homogeneous(result.profiles);
  if(type!=NodeType.homogeneous(result.profiles))throw new IllegalArgumentException("Тип подписки изменился");
  Set<String> seen=new LinkedHashSet<>(),members=new LinkedHashSet<>();
  boolean builtin=previous!=null&&isBuiltin(previous.id);
  if(previous!=null)seen.addAll(previous.seen);
  List<Profile> candidates=new ArrayList<>();
  for(Profile p:result.profiles){
   String id=ProfileList.identity(p);
   if(members.add(id)&&(builtin||explicitImport||!seen.contains(id)))candidates.add(p);
  }
  if(builtin)members.addAll(previous.members);
  seen.addAll(members);
  if(seen.size()>MAX_IDS)throw new IllegalArgumentException("Too many historical source members");
  Object name=result.metadata.values.get("profile-title");
  String title=previous!=null?previous.title:name instanceof String?(String)name:"Подписка "+result.sourceId.substring(0,8);
  Object interval=result.metadata.values.get("profile-update-interval");
  int provider=interval instanceof Number?((Number)interval).intValue():0;
  if(builtin){title=BUILTIN_TITLE;if(provider<=0)provider=24;}
  SubscriptionSchedule schedule=(previous==null?SubscriptionSchedule.defaults():previous.schedule).succeeded(provider,now);
  return new Plan(new Entry(previous==null?result.sourceId:previous.id,cipher,title,seen,members,now,schedule,type),candidates);
 }
}
