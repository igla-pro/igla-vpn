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
 final String name,ruleText,remote,domestic,hosts,geoIpUrl,geoSiteUrl;
 final RoutingSettings.DomainStrategy strategy;
 final boolean hasStrategy,hasHosts,hasFake,geoSourceIgnored,chunksIgnored;
 final boolean globalProxy,fakeEnabled;
 final String routeOrder,issues;
 final boolean completeRouting;
 private RoutingOffer(String name,String rules,RoutingSettings.DomainStrategy strategy,boolean hasStrategy,
   String remote,String domestic,String hosts,boolean hasHosts,boolean hasFake,boolean geoIgnored,boolean chunksIgnored,boolean globalProxy,boolean fakeEnabled,String routeOrder,String issues,boolean completeRouting,String geoIpUrl,String geoSiteUrl){
  this.name=name;ruleText=rules;this.strategy=strategy;this.hasStrategy=hasStrategy;
  this.remote=remote;this.domestic=domestic;this.hosts=hosts;this.hasHosts=hasHosts;this.hasFake=hasFake;
  geoSourceIgnored=geoIgnored;this.chunksIgnored=chunksIgnored;this.globalProxy=globalProxy;this.fakeEnabled=fakeEnabled;this.routeOrder=routeOrder;this.issues=issues;this.completeRouting=completeRouting;this.geoIpUrl=geoIpUrl;this.geoSiteUrl=geoSiteUrl;
 }
 static RoutingOffer parse(String input)throws JSONException{
  if(input==null||input.length()>LIMIT)throw invalid("Слишком большой профиль");
  String raw=input.trim();
  if(raw.contains("%")&&raw.matches("(?i)^[a-z][a-z0-9+.-]*://routing/(?:add|onadd)/[A-Za-z0-9_+/=%-]+$"))
   try{raw=java.net.URLDecoder.decode(raw.replace("+","%2B"),"UTF-8");}catch(java.io.UnsupportedEncodingException impossible){throw invalid("Некорректная кодировка");}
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
  // Provider spelling varies (ProxyIP/ProxyIp, DNSHost/DnsHost).
  JSONObject normalized=new JSONObject();List<String> warnings=new ArrayList<>(),routeWarnings=new ArrayList<>();
  for(Iterator<String> it=j.keys();it.hasNext();){
   String key=it.next(),canonical=null;
   for(String field:FIELDS)if(field.equalsIgnoreCase(key)){canonical=field;break;}
   if(canonical==null){warnings.add("Неизвестное поле: "+key.replaceAll("[^A-Za-z0-9_-]","?"));continue;}
   if(normalized.has(canonical))throw invalid("Дублирующее поле: "+canonical);
   normalized.put(canonical,j.get(key));
  }
  j=normalized;
  if(j.length()==0||j.length()==1&&(j.has("Name")||j.has("LastUpdated")))throw invalid("Нет распознанных параметров маршрутизации");
  boolean globalProxy=!j.has("GlobalProxy")||bool(j,"GlobalProxy");
  boolean fakeEnabled=j.has("FakeDNS")&&bool(j,"FakeDNS");
  String routeOrder=j.has("RouteOrder")?string(j,"RouteOrder"):"block-proxy-direct";
  if(!"block-proxy-direct".equalsIgnoreCase(routeOrder))routeWarnings.add("Порядок правил: "+routeOrder);

  String name=j.has("Name")?string(j,"Name"):"Профиль маршрутизации";
  if(name.isEmpty()||name.length()>100||name.contains("://")||name.matches("(?s).*\\p{C}.*"))name="Профиль маршрутизации";
  RoutingSettings.DomainStrategy strategy=RoutingSettings.DomainStrategy.AS_IS;
  if(j.has("DomainStrategy"))switch(string(j,"DomainStrategy")){
   case "AsIs":break;
   case "IPIfNonMatch":strategy=RoutingSettings.DomainStrategy.IP_IF_NON_MATCH;break;
   case "IPOnDemand":strategy=RoutingSettings.DomainStrategy.IP_ON_DEMAND;break;
   default:routeWarnings.add("Неподдерживаемая стратегия разрешения");
  }
  String geoIpUrl=geoUrl(j,"Geoipurl",routeWarnings),geoSiteUrl=geoUrl(j,"Geositeurl",routeWarnings);
  List<RoutingSettings.Rule> rules=new ArrayList<>();
  for(RoutingSettings.Action action:RoutingSettings.Action.values()){
   String p=action.name().substring(0,1)+action.name().substring(1).toLowerCase(Locale.ROOT);
   add(j,p+"Sites",action,true,rules,routeWarnings,!geoSiteUrl.isEmpty());add(j,p+"Ip",action,false,rules,routeWarnings,!geoIpUrl.isEmpty());
  }
  List<String> lines=new ArrayList<>();
  for(RoutingSettings.Rule r:rules)lines.add(r.action.name().toLowerCase(Locale.ROOT)+" "+r.kind.name().toLowerCase(Locale.ROOT)+" "+r.value);
  String remote="",domestic="";
  try{remote=endpoint(j,"Remote");}catch(Exception invalid){warnings.add("VPN DNS: "+invalid.getMessage());}
  try{domestic=endpoint(j,"Domestic");}catch(Exception invalid){warnings.add("Direct DNS: "+invalid.getMessage());}
  String hosts="";
  if(j.has("DnsHosts")){
   JSONObject h=j.optJSONObject("DnsHosts");List<String> entries=new ArrayList<>();
   if(h==null||h.length()>1000)warnings.add("Некорректные DNS Hosts");
   else for(Iterator<String> it=h.keys();it.hasNext();){
    String host=it.next();
    try{
     Object hostValue=h.get(host);JSONArray ips=hostValue instanceof JSONArray?(JSONArray)hostValue:new JSONArray().put(hostValue);
     if(ips.length()>32)throw invalid("Слишком много IP");
     for(int i=0;i<ips.length();i++)entries.add(RoutingSettings.normalize(RoutingSettings.Kind.EXACT,host)+" "+literal(ips.getString(i)));
    }catch(Exception invalid){warnings.add("Неподдерживаемое правило Hosts");}
   }
   hosts=String.join("\n",entries);
  }
  if(!globalProxy&&strategy==RoutingSettings.DomainStrategy.IP_IF_NON_MATCH)routeWarnings.add("IPIfNonMatch с Direct по умолчанию не поддерживается");
  if(fakeEnabled&&(!rules.isEmpty()||!globalProxy||strategy!=RoutingSettings.DomainStrategy.AS_IS||!domestic.isEmpty()))warnings.add("FakeDNS несовместим с импортированной маршрутизацией или Direct DNS");
  boolean complete=routeWarnings.isEmpty();
  warnings.addAll(routeWarnings);
  return new RoutingOffer(name,String.join("\n",lines),strategy,j.has("DomainStrategy"),remote,domestic,hosts,j.has("DnsHosts"),
   j.has("FakeDNS"),false,false,globalProxy,fakeEnabled,routeOrder,String.join("\n",warnings),complete,geoIpUrl,geoSiteUrl);
 }
 private static String geoUrl(JSONObject j,String key,List<String> warnings){
  if(!j.has(key))return "";
  try{String value=string(j,key);if(value.isEmpty())return "";return Subscription.validateUrl(value).toExternalForm();}
  catch(Exception invalid){warnings.add(key+": недопустимый HTTPS-адрес");return "";}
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
 private static void add(JSONObject j,String key,RoutingSettings.Action action,boolean site,List<RoutingSettings.Rule> out,List<String> warnings,boolean provider)throws JSONException{
  if(!j.has(key))return;
  Object valueList=j.opt(key);
  JSONArray a=valueList instanceof JSONArray?(JSONArray)valueList:new JSONArray();
  if(valueList instanceof String){for(String token:((String)valueList).split("[,\\r\\n]+"))if(!token.trim().isEmpty())a.put(token.trim());}
  else if(!(valueList instanceof JSONArray)){warnings.add(key+": неподдерживаемый формат списка");return;}
  if(a.length()+out.size()>1000)throw invalid("Слишком много правил");
  for(int i=0;i<a.length();i++){
   Object value=a.get(i);if(!(value instanceof String)){warnings.add(key+": правило не строка");continue;}
   String raw=((String)value).trim();RoutingSettings.Kind kind=site?RoutingSettings.Kind.DOMAIN:RoutingSettings.Kind.IP;
   if(site&&raw.startsWith("geosite:")){kind=RoutingSettings.Kind.GEOSITE;raw=raw.substring(8);}
   else if(!site&&raw.startsWith("geoip:")){kind=RoutingSettings.Kind.GEOIP;raw=raw.substring(6);}
   else if(site&&raw.startsWith("full:")){kind=RoutingSettings.Kind.EXACT;raw=raw.substring(5);}
   else if(site&&raw.startsWith("domain:"))raw=raw.substring(7);
   else if(site&&raw.contains(":")){warnings.add(key+": "+raw.substring(0,Math.min(raw.length(),120)));continue;}
   try{RoutingSettings.Rule rule=new RoutingSettings.Rule(action,kind,raw);if((kind==RoutingSettings.Kind.GEOIP||kind==RoutingSettings.Kind.GEOSITE)&&!provider&&!GeoStore.supported(kind,rule.value))throw invalid("Неизвестная геокатегория без URL базы");out.add(rule);}
   catch(IllegalArgumentException unsupported){warnings.add(key+": "+raw.substring(0,Math.min(raw.length(),120))+" — "+unsupported.getMessage());}
  }
 }
 private static String endpoint(JSONObject j,String prefix)throws JSONException{
  String type=prefix+"DNSType",domain=prefix+"DNSDomain",ip=prefix+"DNSIP",alias=prefix+"Dns";
  if(!j.has(type)&&!j.has(domain)&&!j.has(ip)&&!j.has(alias))return "";
  String d=j.has(domain)?string(j,domain):"";
  if(d.isEmpty()&&j.has(alias)&&string(j,alias).startsWith("https://"))d=string(j,alias);
  String t=j.has(type)?string(j,type):d.startsWith("https://")?"DoH":"DoU";
  String addr=j.has(ip)&&!string(j,ip).isEmpty()?literal(string(j,ip)):j.has(alias)&&!string(j,alias).isEmpty()&&!string(j,alias).contains("://")?literal(string(j,alias)):"";
  if(j.has(ip)&&j.has(alias)&&!string(j,alias).isEmpty()&&!string(j,alias).contains("://")&&!addr.equals(literal(string(j,alias))))throw invalid("Конфликт адресов DNS");
  if("DoU".equalsIgnoreCase(t)||"udp".equalsIgnoreCase(t)){
   if(addr.isEmpty()||!d.isEmpty())throw invalid("DoU требует IP и пустой DNSDomain");
   return new DnsSettings.Endpoint("udp://"+(addr.contains(":")?"["+addr+"]":addr)+":53").address();
  }
  if("DoH".equalsIgnoreCase(t)||"https".equalsIgnoreCase(t)){
   DnsSettings.Endpoint e=new DnsSettings.Endpoint(d);
   if(!e.type.equals("https")||(!addr.isEmpty()&&!literal(e.host).equals(addr)))throw invalid("DoH: требуется HTTPS с совпадающим IP");
   return e.address();
  }
  throw invalid("Неподдерживаемый тип DNS");
 }
 RoutingSettings providerRouting(){
  List<RoutingSettings.Rule> rules=RoutingSettings.parseRules(ruleText);
  RoutingSettings.DomainStrategy effective=!globalProxy&&strategy==RoutingSettings.DomainStrategy.IP_IF_NON_MATCH?RoutingSettings.DomainStrategy.AS_IS:strategy;
  RoutingSettings.Action fallback=globalProxy?RoutingSettings.Action.PROXY:RoutingSettings.Action.DIRECT;
  if(rules.isEmpty()&&globalProxy&&effective==RoutingSettings.DomainStrategy.AS_IS)return RoutingSettings.defaults();
  return new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,Collections.emptyList(),Collections.emptyList(),rules,false,Collections.emptyList(),effective,false,fallback);
 }
 boolean hasDns(){return !remote.isEmpty()||!domestic.isEmpty()||hasHosts||hasFake;}
 DnsSettings providerDns(){
  String vpn=remote.isEmpty()?DnsSettings.DEFAULT_VPN_DNS:remote;
  String direct=domestic.isEmpty()?DnsSettings.DEFAULT_VPN_DNS:domestic;
  boolean fake=completeRouting&&hasFake&&fakeEnabled&&providerRouting().mode==RoutingSettings.Mode.GLOBAL&&domestic.isEmpty();
  return new DnsSettings(true,!domestic.isEmpty(),fake,vpn,direct,DnsSettings.Strategy.AUTO,hosts,
   domestic.isEmpty()?DnsSettings.Source.AUTO:DnsSettings.Source.CUSTOM,DnsSettings.Source.AUTO,direct,!remote.isEmpty(),remote.isEmpty()?DnsSettings.Source.AUTO:DnsSettings.Source.CUSTOM);
 }
 static final class Draft{
  final RoutingSettings routing;final DnsSettings dns;
  Draft(RoutingSettings r,DnsSettings d){routing=r;dns=d;}
 }
 Draft draft(RoutingSettings old,DnsSettings dns,ConnectionSettings connection,String engine){
  if(!completeRouting)throw invalid("Неполная маршрутизация: "+issues);
  if(!geoIpUrl.isEmpty()||!geoSiteUrl.isEmpty())throw invalid("Геобазы провайдера назначаются через транспортный пресет подписки");
  RoutingSettings.DomainStrategy s=hasStrategy?strategy:old.domainStrategy;
  List<RoutingSettings.Rule> rules=RoutingSettings.parseRules(ruleText);
  RoutingSettings r=new RoutingSettings(RoutingSettings.Mode.CUSTOM,old.apps,old.sites,old.packages,rules,old.blockAds,old.ads,s,false,globalProxy?RoutingSettings.Action.PROXY:RoutingSettings.Action.DIRECT,old.mode==RoutingSettings.Mode.CUSTOM?old.udpRules:Collections.emptyList());
  boolean split=dns.split||!domestic.isEmpty();
  DnsSettings next=new DnsSettings(dns.enabled||!remote.isEmpty()||!domestic.isEmpty()||hasHosts||s!=RoutingSettings.DomainStrategy.AS_IS,
   split,hasFake?fakeEnabled:dns.fake,remote.isEmpty()?dns.remote.address():remote,domestic.isEmpty()?dns.domestic.address():domestic,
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
   
   "\n\nDirect отправляет трафик вне VPN. Изменения действуют при следующем подключении.";
 }
 String summary(){
  return "DNS VPN: "+(remote.isEmpty()?"не указан":remote)+"\nDNS Direct: "+(domestic.isEmpty()?"не указан":domestic)+
   "\nDomainStrategy: "+(hasStrategy?strategy.name():"не указана")+"\nFakeDNS: "+(hasFake?(fakeEnabled?"включён":"выключен"):"не указан")+
   "\nМаршрут по умолчанию: "+(globalProxy?"VPN":"Direct")+"\nПорядок: "+routeOrder+"\n\n"+(ruleText.isEmpty()?"Нет правил":ruleText)+
   (hasHosts?"\n\nDNS Hosts:\n"+hosts:"")+
   (geoSourceIgnored?"\nURL геобаз не применены.":"")+(!geoIpUrl.isEmpty()||!geoSiteUrl.isEmpty()?"\nГеобазы провайдера: отдельное обновление для пресета.":"")+
   (issues.isEmpty()?"":"\n\nНе применены / требуют проверки:\n"+issues)+
   (completeRouting?"":"\nМаршрутизация неполная: автоматическое назначение отключено.");
 }
 JSONObject serialize()throws JSONException{
  return new JSONObject().put("name",name).put("rules",ruleText).put("strategy",strategy.name()).put("hasStrategy",hasStrategy)
   .put("remote",remote).put("domestic",domestic).put("hosts",hosts).put("hasHosts",hasHosts).put("hasFake",hasFake)
   .put("geoIgnored",geoSourceIgnored).put("chunksIgnored",false).put("geoIpUrl",geoIpUrl).put("geoSiteUrl",geoSiteUrl)
   .put("globalProxy",globalProxy).put("fakeEnabled",fakeEnabled).put("routeOrder",routeOrder).put("issues",issues).put("completeRouting",completeRouting);
 }
 static RoutingOffer deserialize(JSONObject j)throws JSONException{
  String name=j.getString("name"),rules=j.getString("rules"),remote=j.getString("remote"),domestic=j.getString("domestic"),hosts=j.getString("hosts");
  RoutingSettings.parseRules(rules);
  if(!remote.isEmpty())new DnsSettings.Endpoint(remote);if(!domestic.isEmpty())new DnsSettings.Endpoint(domestic);
  return new RoutingOffer(name,rules,RoutingSettings.DomainStrategy.valueOf(j.getString("strategy")),j.getBoolean("hasStrategy"),
   remote,domestic,hosts,j.getBoolean("hasHosts"),j.getBoolean("hasFake"),j.getBoolean("geoIgnored"),j.getBoolean("chunksIgnored"),j.optBoolean("globalProxy",true),j.optBoolean("fakeEnabled",false),j.optString("routeOrder","block-proxy-direct"),j.optString("issues",""),j.optBoolean("completeRouting",true),j.optString("geoIpUrl",""),j.optString("geoSiteUrl",""));
 }
}
