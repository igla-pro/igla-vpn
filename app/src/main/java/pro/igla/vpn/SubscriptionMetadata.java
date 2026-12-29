package pro.igla.vpn;
import java.util.*;
import java.nio.charset.StandardCharsets;
import org.json.*;

/** Passive provider hints; never execute or persist provider commands. */
final class SubscriptionMetadata {
 private static final Set<String> FIELDS=new HashSet<>(Arrays.asList("profile-title","subscription-name","profile-description",
     "subscription-userinfo","profile-update-interval","routing-geo-update-interval","routing-enable","announce","announce-url",
     "support-url","profile-web-page-url","homepage"));
 private static final Set<String> COMMANDS=new HashSet<>(Arrays.asList("new-url","new-domain","routing","autorouting",
     "usechunkfiles","hide-url","banner","support-email"));
 final Map<String,Object> values;
 final Map<String,String> origins;
 final Map<String,String> transportFields;
 final int ignored,invalid;
 final boolean routingOffered,obsoleteChunks;
 final RoutingOffer offer;
 private SubscriptionMetadata(Map<String,Object> v,Map<String,String> o,Map<String,String> transport,int ignored,int invalid,boolean routing,boolean chunks,RoutingOffer offer){
  values=Collections.unmodifiableMap(new LinkedHashMap<>(v));origins=Collections.unmodifiableMap(new LinkedHashMap<>(o));
  transportFields=Collections.unmodifiableMap(new LinkedHashMap<>(transport));
  this.ignored=ignored;this.invalid=invalid;routingOffered=routing;obsoleteChunks=chunks;this.offer=offer;
 }
 /** The second identity can supply metadata absent from the first; explicit
  * first-response values win on conflicts. Never combine disagreeing routing rules. */
 static SubscriptionMetadata merge(SubscriptionMetadata first,SubscriptionMetadata second){
  Map<String,Object> values=new LinkedHashMap<>(second.values);values.putAll(first.values);
  Map<String,String> origins=new LinkedHashMap<>(second.origins);origins.putAll(first.origins);
  Map<String,String> transport=new LinkedHashMap<>(second.transportFields);transport.putAll(first.transportFields);
  if(first.offer==null||!first.offer.completeRouting&&second.offer!=null&&second.offer.completeRouting){
   if(second.values.containsKey("routing-enable")){values.put("routing-enable",second.values.get("routing-enable"));origins.put("routing-enable",second.origins.get("routing-enable"));}
  }
  return new SubscriptionMetadata(values,origins,transport,first.ignored+second.ignored,first.invalid+second.invalid,
   first.routingOffered||second.routingOffered,first.obsoleteChunks||second.obsoleteChunks,
   first.offer!=null&&(first.offer.completeRouting||second.offer==null||!second.offer.completeRouting)?first.offer:second.offer);
 }
 static final class Builder {
  private final Map<String,List<String>> headers=new HashMap<>(),body=new HashMap<>();
  int ignored,invalid,lines;
  private boolean routing,chunks;
  private final List<String> headerOffers=new ArrayList<>(),bodyOffers=new ArrayList<>();
  private void offer(List<String> list,String raw){
   String value=raw!=null&&raw.length()<=RoutingOffer.LIMIT?raw.trim():null;
   if(!list.contains(value)&&list.size()<2)list.add(value);
  }
  void routingJson(Object raw){
   if(raw instanceof JSONObject||raw instanceof String){routing=true;offer(bodyOffers,raw.toString());}
  }
  Builder(Map<String,List<String>> source){
   if(source==null)return;
   for(Map.Entry<String,List<String>> e:source.entrySet()){
    if(e.getKey()==null||e.getValue()==null)continue;
    String key=e.getKey().toLowerCase(Locale.ROOT).trim();
    if(!FIELDS.contains(key)&&!COMMANDS.contains(key)&&transportName(key)==null)continue;
    for(String v:e.getValue())accept(headers,key,v);
   }
  }
  void comment(String line){
   if(++lines>256){ignored++;return;}
   int colon=line.indexOf(':');
   if(colon<0||colon>100){ignored++;return;}
   accept(body,line.substring(1,colon).trim().toLowerCase(Locale.ROOT),line.substring(colon+1).trim());
  }
  boolean command(String line){
   String lower=line.toLowerCase(Locale.ROOT);
   if(lower.matches("^(?:[a-z][a-z0-9+.-]*:|:)//(?:(?:auto)?routing|onadd)(?:/.*)?$")){
    routing=true;offer(bodyOffers,line);ignored++;return true;
   }
   return false;
  }
  private void accept(Map<String,List<String>> into,String key,String value){
   if(COMMANDS.contains(key)){
    if(key.equals("routing")||key.equals("autorouting")){routing=true;offer(into==headers?headerOffers:bodyOffers,value);}
    if(key.equals("usechunkfiles"))chunks=true;
    ignored++;return;
   }
   if(!FIELDS.contains(key)&&transportName(key)==null){ignored++;return;}
   List<String> list=into.computeIfAbsent(key,k->new ArrayList<>());
   if(list.size()>=2){invalid++;return;}
   list.add(value==null||value.length()>4096?null:value.trim());
  }
  private Object read(Map<String,List<String>> source,String key){
   List<String> list=source.get(key);if(list==null)return null;
   if(list.size()!=1||list.get(0)==null){invalid++;return null;}
   try{return parse(key,list.get(0));}catch(RuntimeException e){invalid++;return null;}
  }
  // Only transport keys already supported by the VPN compiler, not arbitrary
  // provider directives or ordinary HTTP Host/SNI headers.
  private static String transportName(String key){
   for(String name:DpiOptions.SERVER_FIELDS)if(name.equalsIgnoreCase(key))return name;
   return null;
  }
  private String readTransport(Map<String,List<String>> source,String name){
   List<String> list=source.get(name.toLowerCase(Locale.ROOT));if(list==null)return null;
   if(list.size()!=1||list.get(0)==null||list.get(0).isEmpty()){invalid++;return null;}
   String value=list.get(0);
   TransportFields one=new TransportFields();one.values.put(name,value);
   try{one.validate();return value;}catch(IllegalArgumentException invalidValue){invalid++;return null;}
  }
  SubscriptionMetadata build(){
   Map<String,Object> values=new LinkedHashMap<>();Map<String,String> origins=new LinkedHashMap<>();
   for(String key:Arrays.asList("profile-title","profile-description","subscription-userinfo","profile-update-interval","routing-geo-update-interval","routing-enable",
     "announce","announce-url","support-url","profile-web-page-url","homepage")){
    Object v=read(headers,key);String origin="header";
    if(v==null&&key.equals("profile-title"))v=read(headers,"subscription-name");
    if(v==null){origin="body";v=read(body,key);if(v==null&&key.equals("profile-title"))v=read(body,"subscription-name");}
    if(v!=null){values.put(key,v);origins.put(key,origin);}
   }
   RoutingOffer proposal=null;
   for(List<String> proposals:Arrays.asList(headerOffers,bodyOffers)){
    if(proposals.isEmpty())continue;
    if(proposals.size()!=1||proposals.get(0)==null){invalid++;continue;}
    try{RoutingOffer candidate=RoutingOffer.parse(proposals.get(0));
     if(proposal==null||!proposal.completeRouting&&candidate.completeRouting)proposal=candidate;
     if(proposal.completeRouting)break;
    }catch(Exception e){invalid++;}
   }
   Map<String,String> transport=new LinkedHashMap<>();
   for(String name:DpiOptions.SERVER_FIELDS){
    String value=readTransport(headers,name);
    if(value==null)value=readTransport(body,name);
    if(value!=null)transport.put(name,value);
   }
   return new SubscriptionMetadata(values,origins,transport,ignored,invalid,routing,chunks,proposal);
  }
 }
 private static Object parse(String key,String raw){
  if(key.equals("routing-enable")){
   if("true".equalsIgnoreCase(raw)||"1".equals(raw))return true;
   if("false".equalsIgnoreCase(raw)||"0".equals(raw))return false;
   throw new IllegalArgumentException();
  }
  if(Arrays.asList("announce-url","support-url","profile-web-page-url","homepage").contains(key)){
   try{
    java.net.URI url=new java.net.URI(raw);
    if(!"https".equalsIgnoreCase(url.getScheme())||url.getHost()==null||url.getRawUserInfo()!=null||
      url.getRawQuery()!=null||url.getRawFragment()!=null||raw.length()>2048)throw new IllegalArgumentException();
    return url.toASCIIString();
   }catch(java.net.URISyntaxException e){throw new IllegalArgumentException();}
  }
  if(key.equals("profile-title")||key.equals("subscription-name")||key.equals("profile-description")||key.equals("announce")){
   String s=raw;
   if(s.regionMatches(true,0,"base64:",0,7))s=new String(Subscription.decodeBase64(s.substring(7)),StandardCharsets.UTF_8);
   s=s.trim();
   int max=key.equals("announce")?1000:key.equals("profile-description")?500:100;
   if(s.isEmpty()||s.length()>max||s.matches("(?s).*\\p{C}.*")||s.contains("://")||s.contains("\uFFFD"))throw new IllegalArgumentException();
   return s;
  }
  if(key.equals("subscription-userinfo")){
   Map<String,Long> info=new LinkedHashMap<>();
   if(raw.equals("0"))return Collections.unmodifiableMap(info);
   for(String item:raw.split(";",-1)){
    if(item.trim().isEmpty())continue;
    String[] p=item.trim().split("=",2);
    if(p.length!=2||!Arrays.asList("upload","download","total","expire").contains(p[0])||info.containsKey(p[0]))throw new IllegalArgumentException();
    long n=number(p[1].trim());
    if(p[0].equals("expire")){
     if(n>32000000000L)n/=1000L;
     if(n>253402300799L)throw new IllegalArgumentException();
    }
    info.put(p[0],n);
   }
   if(info.isEmpty())throw new IllegalArgumentException();
   return Collections.unmodifiableMap(info);
  }
  long n=number(raw);
  if(n>8760||(key.equals("profile-update-interval")&&n==0))throw new IllegalArgumentException();
  return n;
 }
 private static long number(String raw){if(!raw.matches("[0-9]{1,19}"))throw new IllegalArgumentException();return Long.parseLong(raw);}
 static String hash(String value){
  try{
   byte[] digest=java.security.MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
   StringBuilder b=new StringBuilder();for(byte v:digest)b.append(String.format(Locale.ROOT,"%02x",v&255));return b.toString();
  }catch(java.security.NoSuchAlgorithmException e){throw new AssertionError(e);}
 }
 JSONObject receipt(Subscription.Result result,int added,long now)throws JSONException{
  JSONObject data=new JSONObject();JSONObject source=new JSONObject();
  for(Map.Entry<String,Object> item:values.entrySet()){
   Object v=item.getValue();data.put(item.getKey(),v instanceof Map?new JSONObject((Map<?,?>)v):v);
   source.put(item.getKey(),origins.get(item.getKey()));
  }
  return new JSONObject().put("sourceId",result.sourceId).put("time",now)
    .put("profiles",result.profiles.size()).put("added",added)
    .put("values",data).put("origins",source).put("ignored",ignored).put("invalid",invalid)
    .put("routingOffered",routingOffered).put("obsoleteChunks",obsoleteChunks).put("routingOffer",offer==null?JSONObject.NULL:offer.serialize());
 }
 static String store(String previous,JSONObject receipt)throws JSONException{
  JSONArray old;try{old=new JSONArray(previous);}catch(JSONException bad){old=new JSONArray();}
  JSONArray next=new JSONArray().put(receipt);
  for(int i=0;i<old.length()&&next.length()<16;i++){
   JSONObject entry=old.optJSONObject(i);
   if(entry!=null&&!receipt.getString("sourceId").equals(entry.optString("sourceId")))next.put(entry);
  }
  return next.toString();
 }
 static String display(String serialized){
  try{
   JSONArray all=new JSONArray(serialized);if(all.length()==0)return "История импорта пока пуста.";
   List<String> entries=new ArrayList<>();
   for(int i=0;i<Math.min(all.length(),16);i++){
    JSONObject e=all.getJSONObject(i),v=e.getJSONObject("values"),o=e.getJSONObject("origins");
    StringBuilder b=new StringBuilder(v.optString("profile-title","Подписка / список серверов"));
    b.append("\n").append(new java.util.Date(e.optLong("time")));
    b.append("\nПрофилей: ").append(e.optInt("profiles")).append(" · добавлено: ").append(e.optInt("added"));
    if(v.has("profile-description"))b.append("\n").append(v.getString("profile-description"));
    if(v.has("announce"))b.append("\nОбъявление: ").append(v.getString("announce"));
    if(v.has("announce-url"))b.append("\nОбъявление (ссылка): ").append(v.getString("announce-url"));
    if(v.has("support-url"))b.append("\nПоддержка: ").append(v.getString("support-url"));
    if(v.has("profile-web-page-url"))b.append("\nСтраница подписки: ").append(v.getString("profile-web-page-url"));
    if(v.has("homepage"))b.append("\nСайт: ").append(v.getString("homepage"));
    JSONObject info=v.optJSONObject("subscription-userinfo");
    if(info!=null){
     if(info.has("download"))b.append("\nВходящий: ").append(info.getLong("download")).append(" Б");
     if(info.has("upload"))b.append("\nИсходящий: ").append(info.getLong("upload")).append(" Б");
     if(info.has("total"))b.append("\nЛимит: ").append(info.getLong("total")).append(" Б");
     if(info.optLong("expire",0)>0)b.append("\nДействует до: ").append(new java.util.Date(info.getLong("expire")*1000L));
    }
    if(v.has("profile-update-interval"))b.append("\nИнтервал подписки: ").append(v.getLong("profile-update-interval")).append(" ч (не активирован)");
    if(v.has("routing-geo-update-interval"))b.append("\nИнтервал геобаз: ").append(v.getLong("routing-geo-update-interval")).append(" ч (не активирован)");
    if(v.length()>0){
     List<String> from=new ArrayList<>();
     for(Iterator<String> it=o.keys();it.hasNext();){String key=it.next();from.add(key+"="+o.optString(key));}
     b.append("\nИсточник полей: ").append(String.join(", ",from));
    }
    b.append("\nПропущенные метаданные: ").append(e.optInt("ignored")).append(" · некорректны: ").append(e.optInt("invalid"));
    if(e.optBoolean("routingOffered")){
     JSONObject offer=e.optJSONObject("routingOffer");
     b.append(offer==null?"\nМаршрутизация: профиль не распознан.":"\nМаршрутизация: настройки сохранены в импорте; назначение в транспортном пресете.");
     if(offer!=null&&!offer.optString("issues").isEmpty())b.append("\nОграничения:\n").append(offer.optString("issues"));
    }
    if(e.optBoolean("obsoleteChunks"))b.append("\nUseChunkFiles проигнорирован.");
    entries.add(b.toString());
   }
   return String.join("\n\n",entries);
  }catch(Exception e){return "Не удалось прочитать историю импорта.";}
 }
}
