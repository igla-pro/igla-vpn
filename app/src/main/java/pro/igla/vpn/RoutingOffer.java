package pro.igla.vpn;
import org.json.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

/** Restricted, inert provider proposal. Never download or execute arbitrary config. */
final class RoutingOffer {
 static final int LIMIT=65536;
 private static final Set<String> FIELDS=new HashSet<>(Arrays.asList("Name","GlobalProxy","RouteOrder","DomainStrategy",
  "BlockSites","BlockIp","ProxySites","ProxyIp","DirectSites","DirectIp",
  "RemoteDNSType","RemoteDNSDomain","RemoteDNSIP","RemoteDns","DomesticDNSType","DomesticDNSDomain","DomesticDNSIP","DomesticDns",
  "DnsHosts","FakeDNS","Geoipurl","Geositeurl","LastUpdated","UseChunkFiles"));
 final String name,ruleText,remote,domestic,hosts;
 final RoutingSettings.DomainStrategy strategy;
 final boolean hasStrategy,hasHosts,hasFake,geoSourceIgnored,chunksIgnored;
 private RoutingOffer(String name,String rules,RoutingSettings.DomainStrategy strategy,boolean hasStrategy,
   String remote,String domestic,String hosts,boolean hasHosts,boolean hasFake,boolean geoIgnored,boolean chunksIgnored){
  this.name=name;ruleText=rules;this.strategy=strategy;this.hasStrategy=hasStrategy;
  this.remote=remote;this.domestic=domestic;this.hosts=hosts;this.hasHosts=hasHosts;this.hasFake=hasFake;
  geoSourceIgnored=geoIgnored;this.chunksIgnored=chunksIgnored;
 }
 static RoutingOffer parse(String input)throws JSONException{
  if(input==null||input.length()>LIMIT)throw invalid("Слишком большой профиль");
  String raw=input.trim();
  if(raw.matches("(?i)^(?:[a-z][a-z0-9+.-]*:|:)//routing/(?:add|onadd)/[A-Za-z0-9_+/=-]+$")){
   raw=raw.substring(raw.toLowerCase(Locale.ROOT).indexOf("/routing/")+9);
   raw=raw.substring(raw.indexOf('/')+1);
  }
  if(raw.regionMatches(true,0,"base64:",0,7))raw=raw.substring(7);
  if(!raw.startsWith("{")){
   if(!raw.matches("[A-Za-z0-9_+/=\\s-]+"))throw invalid("Внешние ссылки и команды не поддерживаются");
   try{raw=new String(Subscription.decodeBase64(raw),StandardCharsets.UTF_8);}
   catch(RuntimeException e){throw invalid("Некорректный Base64");}
  }
  if(raw.length()>LIMIT||!raw.trim().startsWith("{"))throw invalid("Ожидается JSON профиля");
  JSONTokener tokener=new JSONTokener(raw);
  Object value=tokener.nextValue();
  if(!(value instanceof JSONObject)||tokener.nextClean()!=0)throw invalid("Ожидается один JSON профиля");
  JSONObject j=(JSONObject)value;
  for(Iterator<String> it=j.keys();it.hasNext();)if(!FIELDS.contains(it.next()))throw invalid("Неподдерживаемые поля профиля");
  if(j.has("GlobalProxy")&&!bool(j,"GlobalProxy"))throw invalid("Прямой маршрут по умолчанию не поддерживается");
  if(j.has("RouteOrder")&&!"block-proxy-direct".equalsIgnoreCase(string(j,"RouteOrder")))throw invalid("Неподдерживаемый порядок правил");
  if(j.has("FakeDNS")&&bool(j,"FakeDNS"))throw invalid("Импорт FakeDNS=true пока не поддерживается");
  String name=j.has("Name")?string(j,"Name"):"Профиль маршрутизации";
  if(name.isEmpty()||name.length()>100||name.contains("://")||name.matches("(?s).*\\p{C}.*"))throw invalid("Некорректное название");
  RoutingSettings.DomainStrategy strategy=RoutingSettings.DomainStrategy.AS_IS;
  if(j.has("DomainStrategy"))switch(string(j,"DomainStrategy")){
   case "AsIs":break;
   case "IPIfNonMatch":strategy=RoutingSettings.DomainStrategy.IP_IF_NON_MATCH;break;
   case "IPOnDemand":strategy=RoutingSettings.DomainStrategy.IP_ON_DEMAND;break;
   default:throw invalid("Неподдерживаемая стратегия разрешения");
  }
  List<RoutingSettings.Rule> rules=new ArrayList<>();
  for(RoutingSettings.Action action:RoutingSettings.Action.values()){
   String p=action.name().substring(0,1)+action.name().substring(1).toLowerCase(Locale.ROOT);
   add(j,p+"Sites",action,true,rules);add(j,p+"Ip",action,false,rules);
  }
  List<String> lines=new ArrayList<>();
  for(RoutingSettings.Rule r:rules)lines.add(r.action.name().toLowerCase(Locale.ROOT)+" "+r.kind.name().toLowerCase(Locale.ROOT)+" "+r.value);
  String remote=endpoint(j,"Remote"),domestic=endpoint(j,"Domestic");
  String hosts="";
  if(j.has("DnsHosts")){
   JSONObject h=j.getJSONObject("DnsHosts");if(h.length()>1000)throw invalid("Слишком много DNS Hosts");
   List<String> entries=new ArrayList<>();
   for(Iterator<String> it=h.keys();it.hasNext();){String host=it.next();String ip=string(h,host);
    entries.add(RoutingSettings.normalize(RoutingSettings.Kind.EXACT,host)+" "+literal(ip));}
   hosts=String.join("\n",entries);
  }
  return new RoutingOffer(name,String.join("\n",lines),strategy,j.has("DomainStrategy"),remote,domestic,hosts,j.has("DnsHosts"),
   j.has("FakeDNS"),j.has("Geoipurl")||j.has("Geositeurl"),j.has("UseChunkFiles"));
 }
 private static IllegalArgumentException invalid(String s){return new IllegalArgumentException(s);}
 private static String string(JSONObject j,String key)throws JSONException{
  Object v=j.get(key);if(!(v instanceof String))throw invalid("Некорректный тип поля");
  return ((String)v).trim();
 }
 private static boolean bool(JSONObject j,String key)throws JSONException{
  Object v=j.get(key);if(v instanceof Boolean)return (Boolean)v;
  if(v instanceof String){if("true".equalsIgnoreCase((String)v))return true;if("false".equalsIgnoreCase((String)v))return false;}
  throw invalid("Некорректное логическое поле");
 }
 private static String literal(String text){
  if(text.contains("/"))throw invalid("DNS: требуется IP без CIDR");
  return RoutingSettings.normalize(RoutingSettings.Kind.IP,text).split("/")[0];
 }
 private static void add(JSONObject j,String key,RoutingSettings.Action action,boolean site,List<RoutingSettings.Rule> out)throws JSONException{
  if(!j.has(key))return;
  JSONArray a=j.getJSONArray(key);
  if(a.length()+out.size()>1000)throw invalid("Слишком много правил");
  for(int i=0;i<a.length();i++){
   Object value=a.get(i);if(!(value instanceof String))throw invalid("Правило должно быть строкой");
   String raw=((String)value).trim();RoutingSettings.Kind kind=site?RoutingSettings.Kind.DOMAIN:RoutingSettings.Kind.IP;
   if(site&&raw.startsWith("geosite:")){kind=RoutingSettings.Kind.GEOSITE;raw=raw.substring(8);}
   else if(!site&&raw.startsWith("geoip:")){kind=RoutingSettings.Kind.GEOIP;raw=raw.substring(6);}
   else if(site&&raw.startsWith("full:")){kind=RoutingSettings.Kind.EXACT;raw=raw.substring(5);}
   else if(site&&raw.startsWith("domain:"))raw=raw.substring(7);
   else if(site&&raw.contains(":"))throw invalid("Неподдерживаемое доменное правило");
   out.add(new RoutingSettings.Rule(action,kind,raw));
  }
 }
 private static String endpoint(JSONObject j,String prefix)throws JSONException{
  String type=prefix+"DNSType",domain=prefix+"DNSDomain",ip=prefix+"DNSIP",alias=prefix+"Dns";
  if(!j.has(type)&&!j.has(domain)&&!j.has(ip)&&!j.has(alias))return "";
  if(!j.has(type))throw invalid("Укажите тип DNS (DoU или DoH)");
  String t=string(j,type),d=j.has(domain)?string(j,domain):"";
  String addr=j.has(ip)?literal(string(j,ip)):j.has(alias)?literal(string(j,alias)):"";
  if(j.has(ip)&&j.has(alias)&&!addr.equals(literal(string(j,alias))))throw invalid("Конфликт адресов DNS");
  if("DoU".equals(t)){
   if(addr.isEmpty()||!d.isEmpty())throw invalid("DoU требует IP и пустой DNSDomain");
   return new DnsSettings.Endpoint("udp://"+(addr.contains(":")?"["+addr+"]":addr)+":53").address();
  }
  if("DoH".equals(t)){
   DnsSettings.Endpoint e=new DnsSettings.Endpoint(d);
   if(!e.type.equals("https")||(!addr.isEmpty()&&!literal(e.host).equals(addr)))throw invalid("DoH: требуется HTTPS с совпадающим IP");
   return e.address();
  }
  throw invalid("Неподдерживаемый тип DNS");
 }
 static final class Draft{
  final RoutingSettings routing;final DnsSettings dns;
  Draft(RoutingSettings r,DnsSettings d){routing=r;dns=d;}
 }
 Draft draft(RoutingSettings old,DnsSettings dns,ConnectionSettings connection,String engine){
  RoutingSettings.DomainStrategy s=hasStrategy?strategy:old.domainStrategy;
  List<RoutingSettings.Rule> rules=RoutingSettings.parseRules(ruleText);
  RoutingSettings r=new RoutingSettings(RoutingSettings.Mode.CUSTOM,old.apps,old.sites,old.packages,rules,old.blockAds,old.ads,s,false,null,old.mode==RoutingSettings.Mode.CUSTOM?old.udpRules:Collections.emptyList());
  boolean split=dns.split||!domestic.isEmpty();
  DnsSettings next=new DnsSettings(dns.enabled||!remote.isEmpty()||!domestic.isEmpty()||hasHosts||s!=RoutingSettings.DomainStrategy.AS_IS,
   split,hasFake?false:dns.fake,remote.isEmpty()?dns.remote.address():remote,domestic.isEmpty()?dns.domestic.address():domestic,
   dns.strategy,hasHosts?hosts:dns.hostText());
  next.validate(r);connection.validateDns(next);
  if(EngineManager.XRAY.equals(engine)&&(!r.supports(true)||!next.supports(true)))throw invalid("Настройки несовместимы с Xray");
  if(EngineManager.SING.equals(engine)&&(!r.supports(false)||!next.supports(false)))throw invalid("Настройки несовместимы с sing-box");
  if(!((r.supports(true)&&next.supports(true))||(r.supports(false)&&next.supports(false))))throw invalid("Нет совместимого ядра");
  return new Draft(r,next);
 }
 String preview(Draft d){
  return name+"\nРежим: пользовательские правила; по умолчанию VPN\nПриоритет: Block → Proxy → Direct\nDomainStrategy: "+d.routing.domainStrategy+
   "\nСтарые пользовательские правила будут заменены. Настройки приложений и рекламы сохранятся.\n\n"+
   (d.routing.ruleText().isEmpty()?"Нет правил":d.routing.ruleText())+
   "\n\nDNS через VPN: "+d.dns.remote.address()+"\nDNS напрямую: "+(d.dns.split?d.dns.domestic.address():"выключен")+
   "\nDNS включён: "+d.dns.enabled+"\nFakeDNS: "+d.dns.fake+"\nHosts:\n"+d.dns.hostText()+
   (geoSourceIgnored?"\nURL геобаз провайдера не применяются; используются локальные проверенные категории. Их содержание может отличаться.":"")+
   (chunksIgnored?"\nUseChunkFiles проигнорирован.":"")+
   "\n\nDirect отправляет трафик вне VPN. Изменения действуют при следующем подключении.";
 }
 String summary(){
  return "DNS VPN: "+(remote.isEmpty()?"не указан":remote)+"\nDNS Direct: "+(domestic.isEmpty()?"не указан":domestic)+
   "\nDomainStrategy: "+(hasStrategy?strategy.name():"не указана")+"\nFakeDNS: "+(hasFake?"выключен":"не указан")+
   "\nПриоритет правил: Block → Proxy → Direct\n\n"+(ruleText.isEmpty()?"Нет правил":ruleText)+
   (hasHosts?"\n\nDNS Hosts:\n"+hosts:"")+
   (geoSourceIgnored?"\nURL геобаз не применены.":"")+(chunksIgnored?"\nUseChunkFiles не поддерживается.":"")+
   "\n\nDNS VPN может использоваться в связанном DNS-пресете. Direct, Hosts и маршруты предлагаются для отдельного подтверждения в настройках маршрутизации.";
 }
 JSONObject serialize()throws JSONException{
  return new JSONObject().put("name",name).put("rules",ruleText).put("strategy",strategy.name()).put("hasStrategy",hasStrategy)
   .put("remote",remote).put("domestic",domestic).put("hosts",hosts).put("hasHosts",hasHosts).put("hasFake",hasFake)
   .put("geoIgnored",geoSourceIgnored).put("chunksIgnored",chunksIgnored);
 }
 static RoutingOffer deserialize(JSONObject j)throws JSONException{
  String name=j.getString("name"),rules=j.getString("rules"),remote=j.getString("remote"),domestic=j.getString("domestic"),hosts=j.getString("hosts");
  RoutingSettings.parseRules(rules);
  if(!remote.isEmpty())new DnsSettings.Endpoint(remote);if(!domestic.isEmpty())new DnsSettings.Endpoint(domestic);
  return new RoutingOffer(name,rules,RoutingSettings.DomainStrategy.valueOf(j.getString("strategy")),j.getBoolean("hasStrategy"),
   remote,domestic,hosts,j.getBoolean("hasHosts"),j.getBoolean("hasFake"),j.getBoolean("geoIgnored"),j.getBoolean("chunksIgnored"));
 }
}
