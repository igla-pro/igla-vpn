package pro.igla.vpn;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
public final class Subscription {
 private static final java.util.regex.Pattern PROFILE_START=java.util.regex.Pattern.compile(
     "(?:vless|vmess|trojan|ss|hysteria2|hy2|socks(?:4a?|5)?|https?|wireguard|tuic|ssh|amneziawg|turns?|igla-relay|dns(?:\\+tcp)?|doh3?|dot|doq|sdns|udp|tcp|tls|quic)://", java.util.regex.Pattern.CASE_INSENSITIVE);
 private static void addProfile(List<Profile> profiles,String value,SubscriptionMetadata.Builder meta){
  try{if(value.matches("(?is)^vless://00000000-0000-0000-0000-000000000000@0\\.0\\.0\\.0:1(?:[?#].*)?$")){meta.ignored++;return;}profiles.add(Profile.parse(value.replaceAll("^[\\s\\p{Z}]+|[\\s\\p{Z}]+$","")));}catch(IllegalArgumentException ignored){meta.ignored++;}
 }
 static final int LIMIT=2097152;
 private static volatile android.content.Context identityContext;
 static void initIdentity(android.content.Context context){identityContext=context.getApplicationContext();}
 private static synchronized String deviceId(String host){
  android.content.Context context=identityContext;
  if(context==null)return null;
  android.content.SharedPreferences prefs=context.getSharedPreferences("subscription_identity",android.content.Context.MODE_PRIVATE);
  String key=SubscriptionMetadata.hash(host.toLowerCase(Locale.ROOT));
  String id=prefs.getString(key,null);
  if(id==null){id=UUID.randomUUID().toString();if(!prefs.edit().putString(key,id).commit())throw new IllegalStateException("Cannot persist subscription identity");}
  return id;
 }
 private static String asciiHeader(String value){
  String safe=value==null?"":value.replaceAll("[^\\x20-\\x7E]","?");
  return safe.length()>256?safe.substring(0,256):safe;
 }
 static boolean incyCompatibility(android.content.Context context){
  return context!=null&&context.getSharedPreferences("subscription_identity",android.content.Context.MODE_PRIVATE).getBoolean("incy_compatibility",false);
 }
 static void setIncyCompatibility(android.content.Context context,boolean enabled){
  context.getSharedPreferences("subscription_identity",android.content.Context.MODE_PRIVATE).edit().putBoolean("incy_compatibility",enabled).apply();
 }
 static boolean incyCompatibility(){return incyCompatibility(identityContext);}
 interface IdentityFetch { Result fetch(boolean compatibility)throws IOException; }
 static Result fetchBoth(String address,Cancellation cancellation,IdentityFetch fetch)throws IOException{
  Result first=null,second=null; IOException failure=null;
  for(boolean compatibility:new boolean[]{false,true}){
   if(cancellation!=null)cancellation.check();
   try{Result result=fetch.fetch(compatibility);if(result.profiles.isEmpty())throw new IOException("No supported profiles");if(compatibility)second=result;else first=result;}
   catch(IOException|IllegalArgumentException e){
    if(cancellation!=null)cancellation.check();
    IOException err=e instanceof IOException?(IOException)e:new IOException("Invalid subscription response",e);
    // Security and size limits apply to the entire import, not to a user agent.
    // Never reattempt a rejected source with the alternate identity.
    if(terminalFetchFailure(err))throw err;
    if(failure==null)failure=err;else if(failure!=err)failure.addSuppressed(err);
    if(identityContext!=null)android.util.Log.i("IglaSubscription",(compatibility?"INCY":"igLA")+" identity fetch failed");
   }
  }
  if(cancellation!=null)cancellation.check();
  if(first==null&&second==null)throw failure;
  if(first==null)return second;if(second==null)return first;
  Map<String,Profile> merged=new LinkedHashMap<>();for(Profile p:first.profiles)merged.putIfAbsent(ProfileList.identity(p),p);for(Profile p:second.profiles)merged.putIfAbsent(ProfileList.identity(p),p);
  if(merged.size()>20000)throw new IOException("Too many profiles");
  return new Result(new ArrayList<>(merged.values()),SubscriptionMetadata.merge(first.metadata,second.metadata),address);
 }
 private static boolean terminalFetchFailure(IOException failure){
  for(Throwable cause=failure;cause!=null;cause=cause.getCause()){
   String message=cause.getMessage();
   if(Arrays.asList("Unsafe subscription URL","Unsafe subscription address","Cross-origin redirect rejected",
       "Subscription too large","Too many redirects","Redirect without Location","Cancelled").contains(message))return true;
  }
  return false;
 }
 static String userAgent(boolean compatibility){
  return compatibility?"INCY/4.0.3/android":"igLA-VPN/"+BuildConfig.VERSION_NAME;
 }
 private static Map<String,String> identityValues(String host,boolean compatibility){
  Map<String,String> headers=new LinkedHashMap<>();
  headers.put("Accept","*/*");
  String id=deviceId(host);
  if(id!=null){
   headers.put("x-hwid",id);headers.put("X-Device-ID",id);
   headers.put("x-device-os","android");
   headers.put("x-ver-os",asciiHeader(android.os.Build.VERSION.RELEASE));
   headers.put("x-device-model",asciiHeader(android.os.Build.MODEL));
   headers.put("x-client",compatibility?"INCY":"igLA");headers.put("x-app-version",compatibility?"4.0.3":asciiHeader(BuildConfig.VERSION_NAME));
  }
  return headers;
 }
 static okhttp3.Request.Builder identityHeaders(okhttp3.Request.Builder builder,String host){
  return identityHeaders(builder,host,incyCompatibility());
 }
 private static okhttp3.Request.Builder identityHeaders(okhttp3.Request.Builder builder,String host,boolean compatibility){
  for(Map.Entry<String,String> h:identityValues(host,compatibility).entrySet())builder.header(h.getKey(),h.getValue());
  return builder.header("User-Agent",userAgent(compatibility));
 }
 static String identityJson(String address)throws IOException{return identityJson(address,incyCompatibility());}
 static String identityJson(String address,boolean compatibility)throws IOException{
  return new org.json.JSONObject(identityValues(validateUrl(address).getHost(),compatibility)).toString();
 }
 static final class Result {
  final List<Profile> profiles;
  final SubscriptionMetadata metadata;
  final String sourceId,sourceUrl;
  Result(List<Profile> profiles,SubscriptionMetadata metadata,String source){
   this.profiles=Collections.unmodifiableList(new ArrayList<>(profiles));this.metadata=metadata;this.sourceUrl=source;
   Set<String> ids=new TreeSet<>();for(Profile p:profiles)ids.add(ProfileList.identity(p));
   sourceId=SubscriptionMetadata.hash(source==null?"paste:"+String.join(",",ids):"url:"+source);
  }
  private Result(List<Profile> profiles,SubscriptionMetadata metadata,String sourceId,boolean stable,String sourceUrl){
   this.profiles=profiles;this.metadata=metadata;this.sourceId=sourceId;this.sourceUrl=sourceUrl;
  }
  Result withProfiles(List<Profile> nodes){return new Result(Collections.unmodifiableList(new ArrayList<>(nodes)),metadata,sourceId,true,sourceUrl);}
  Result withSourceId(String id){return new Result(profiles,metadata,id,true,sourceUrl);}
 }
 static final String[] PROXY_TYPES={"socks5","socks4","socks4a","http","https"};
 static boolean bareProxy(String line){
  return line.matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}:[0-9]{1,5}|\\[[0-9a-fA-F:]+\\]:[0-9]{1,5}");
 }
 static boolean bareProxyList(String body){
  boolean found=false;
  for(String line:body.split("\\R")){
   line=line.trim();if(line.isEmpty()||line.startsWith("#"))continue;
   if(!bareProxy(line))return false;found=true;
  }
  return found;
 }
 static void rememberProxyType(String source,String type)throws IOException{
  validateUrl(source);
  if(!Arrays.asList(PROXY_TYPES).contains(type)||identityContext==null)throw new IllegalArgumentException("Unknown proxy type");
  if(!identityContext.getSharedPreferences("proxy_source_types",android.content.Context.MODE_PRIVATE).edit()
      .putString(SubscriptionMetadata.hash(source),type).commit())throw new IOException("Не удалось сохранить тип прокси");
 }
 static String proxyTypeHint(String source){
  if(source==null)return null;
  if(identityContext!=null){
   String saved=identityContext.getSharedPreferences("proxy_source_types",android.content.Context.MODE_PRIVATE).getString(SubscriptionMetadata.hash(source),null);
   if(Arrays.asList(PROXY_TYPES).contains(saved))return saved;
  }
  try{
   String path=URI.create(source).getPath().toLowerCase(Locale.ROOT);
   String file=path.substring(path.lastIndexOf('/')+1);
   for(String type:PROXY_TYPES)if(file.matches(".*(?:^|[^a-z0-9])"+type+"(?:[^a-z0-9]|$).*"))return type;
  }catch(Exception ignored){}
  return null;
 }
 public static List<Profile> decode(String body){return new ArrayList<>(decodeInternal(body,Collections.emptyMap(),null,false).profiles);}
 static Result decodeResult(String body,Map<String,List<String>> headers,String source){return decodeInternal(body,headers,source,true);}
 private static Result decodeInternal(String body,Map<String,List<String>> headers,String source,boolean bounded){
 if(bounded&&(body.length()>LIMIT||body.getBytes(StandardCharsets.UTF_8).length>LIMIT))throw new IllegalArgumentException("Subscription too large");
 SubscriptionMetadata.Builder meta=new SubscriptionMetadata.Builder(headers);
 String s=body.trim().replace("\uFEFF","");
 if(Profile.isAwgQuick(s))return new Result(Collections.singletonList(Profile.fromAwgQuick(s)),meta.build(),source);
 if(s.startsWith("<"))throw new IllegalArgumentException("Server returned HTML, not a subscription");
 if(JsonSubscription.looksLike(s))return new Result(JsonSubscription.decode(s,meta),meta.build(),source);
 s=unwrapEnvelope(s,meta);
 s=s.trim().replace("\uFEFF","");
 if(Profile.isAwgQuick(s))return new Result(Collections.singletonList(Profile.fromAwgQuick(s)),meta.build(),source);
 if(JsonSubscription.looksLike(s))return new Result(JsonSubscription.decode(s,meta),meta.build(),source);
 if(s.startsWith("<"))throw new IllegalArgumentException("Unsupported subscription format");
 List<Profile> profiles=new ArrayList<>();
 String proxyType=proxyTypeHint(source);
 // Explicit declaration takes precedence over a filename hint.
 for(String raw:s.split("\\R")){
  String line=raw.trim().toLowerCase(Locale.ROOT);
  if(line.startsWith("#proxy-type:")){
   String type=line.substring(12).trim();
   if(!Arrays.asList(PROXY_TYPES).contains(type))throw new IllegalArgumentException("Unknown proxy type");
   proxyType=type;break;
  }
 }
 // Clipboard text may lose line breaks or use CR, Unicode separators or literal escaped newlines.
 for(String raw:s.split("\\R")){
  String trimmed=raw.trim();
  if(trimmed.matches("(?i)^turns?:[^/].*")){int colon=trimmed.indexOf(':');trimmed=trimmed.substring(0,colon+1)+"//"+trimmed.substring(colon+1);}
  if(trimmed.isEmpty())continue;
  if(trimmed.startsWith("#")){meta.comment(trimmed);continue;}
  if(meta.command(trimmed))continue;
  if(bareProxy(trimmed)&&proxyType!=null){
   addProfile(profiles,proxyType+"://"+trimmed,meta);
   if(bounded&&profiles.size()>20000)throw new IllegalArgumentException("Too many profiles");
   continue;
  }
  if(!PROFILE_START.matcher(trimmed).lookingAt()){meta.ignored++;continue;}
  for(String line:trimmed.replace("\\r\\n","\n").replace("\\n","\n").replace("\\r","\n").split("\\R")){
  line=line.trim();
  if(line.startsWith("#")){meta.comment(line);continue;}
  if(meta.command(line))continue;
  if(!PROFILE_START.matcher(line).lookingAt()){if(!line.isEmpty())meta.ignored++;continue;}
  java.util.regex.Matcher m=PROFILE_START.matcher(line);
  int start=-1;
  while(m.find()){
   int at=m.start();
   if(start<0){start=at;continue;}
   // A second link after whitespace or within a display fragment is a new profile.
   // Do not split embedded scheme strings inside query parameters.
   if(Character.isWhitespace(line.charAt(at-1)) || Character.isSpaceChar(line.charAt(at-1))
       || line.substring(start,at).indexOf('#')>=0){
    addProfile(profiles,line.substring(start,at),meta);
    start=at;
   }
  }
  if(start>=0)addProfile(profiles,line.substring(start),meta);
  }
  if(bounded&&profiles.size()>20000)throw new IllegalArgumentException("Too many profiles");
 }
 if(profiles.isEmpty())throw new IllegalArgumentException("No supported profiles");
 return new Result(profiles,meta.build(),source);
 }
 /** A provider may send leading passive comments followed by a wrapped Base64 body.
  * Only decode an entire ASCII Base64 payload, never URLs embedded in metadata. */
 private static String unwrapEnvelope(String text,SubscriptionMetadata.Builder meta){
  String[] lines=text.split("\\R",-1);
  int first=0;
  while(first<lines.length){
   String line=lines[first].trim();
   if(line.isEmpty()||line.startsWith("#"))first++;
   else break;
  }
  if(first==lines.length)return text;
  String payload=String.join("\n",Arrays.copyOfRange(lines,first,lines.length));
  String compact=payload.replaceAll("[\\s\\p{Z}]","");
  if(compact.isEmpty()||!compact.matches("[A-Za-z0-9+/_-]+={0,2}"))return text;
  try{
   byte[] bytes=decodeBase64(compact);
   String decoded=StandardCharsets.UTF_8.newDecoder()
    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
    .decode(java.nio.ByteBuffer.wrap(bytes)).toString();
   if(!PROFILE_START.matcher(decoded).find()&&!Profile.isAwgQuick(decoded)&&!JsonSubscription.looksLike(decoded.trim().replace("\uFEFF","")))throw new IllegalArgumentException();
   for(int i=0;i<first;i++){
    String line=lines[i].trim();
    if(line.startsWith("#"))meta.comment(line);
   }
   return decoded;
  }catch(IllegalArgumentException|java.nio.charset.CharacterCodingException e){
   throw new IllegalArgumentException("Unsupported subscription format");
  }
 }
 static byte[] decodeBase64(String s){String clean=s.replaceAll("\\s","");try{return Base64.getDecoder().decode(clean);}catch(IllegalArgumentException e){return Base64.getUrlDecoder().decode(clean);}}
 static URL validateUrl(String value)throws IOException{
  try {
   URI u=new URI(value);
   if(!"https".equalsIgnoreCase(u.getScheme())||u.getHost()==null||u.getRawUserInfo()!=null||u.getRawFragment()!=null||
      (u.getPort()!=-1&&u.getPort()!=443)||value.length()>8192)throw new IOException("Unsafe subscription URL");
   String host=u.getHost().toLowerCase(Locale.ROOT);
   if(host.matches("[0-9.]+")&&!host.matches("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}"))throw new IOException("Unsafe subscription URL");
   if(!host.contains(".")||host.endsWith(".localhost")||host.endsWith(".local")||host.endsWith(".internal"))
    throw new IOException("Unsafe subscription URL");
   return u.toURL();
  }catch(URISyntaxException|IllegalArgumentException e){throw new IOException("Unsafe subscription URL");}
 }
 static boolean publicAddress(InetAddress a){
  if(a.isAnyLocalAddress()||a.isLoopbackAddress()||a.isLinkLocalAddress()||a.isSiteLocalAddress()||a.isMulticastAddress())return false;
  byte[] b=a.getAddress();int x=b[0]&255,y=b[1]&255;
  if(b.length==4)return x!=0&&x!=127&&x<224&&!(x==100&&y>=64&&y<=127)&&!(x==192&&y==0)&&!(x==198&&(y==18||y==19||y==51&&(b[2]&255)==100))&&!(x==203&&y==0&&(b[2]&255)==113)&&!(x==192&&y==88&&(b[2]&255)==99);
  return (x&224)==32&&!(x==32&&y==2)&&!(x==32&&y==1&&((b[2]&255)<2||(b[2]&255)==13&&(b[3]&255)==184))&&!(x==63&&y==255);
 }
 static URL redirect(URL current,String location)throws IOException{
  if(location==null)throw new IOException("Redirect without Location");
  URL next=validateUrl(new URL(current,location).toExternalForm());
  if(!current.getHost().equalsIgnoreCase(next.getHost()))throw new IOException("Cross-origin redirect rejected");
  return next;
 }
 public static List<Profile> fetch(String address)throws IOException{return fetchResult(address).profiles;}
 static List<InetAddress> checkedAddresses(String host,okhttp3.Dns resolver)throws UnknownHostException{
  List<InetAddress> addresses=resolver.lookup(host);
  if(addresses==null||addresses.isEmpty())throw new UnknownHostException("No subscription address");
  for(InetAddress a:addresses)if(!publicAddress(a))throw new UnknownHostException("Unsafe subscription address");
  return Collections.unmodifiableList(new ArrayList<>(addresses));
 }
 static final class Cancellation {
  private final java.util.concurrent.atomic.AtomicBoolean cancelled=new java.util.concurrent.atomic.AtomicBoolean();
  private final java.util.concurrent.atomic.AtomicReference<okhttp3.Call> call=new java.util.concurrent.atomic.AtomicReference<>();
  boolean cancelled(){return cancelled.get();}
  void check()throws IOException{if(cancelled())throw new IOException("Cancelled");}
  void attach(okhttp3.Call c)throws IOException{call.set(c);if(cancelled()){c.cancel();throw new IOException("Cancelled");}}
  void detach(okhttp3.Call c){call.compareAndSet(c,null);}
  void cancel(){cancelled.set(true);okhttp3.Call c=call.get();if(c!=null)c.cancel();}
 }
 static Result fetchResult(String address)throws IOException{return fetchResult(address,null,null);}
 static Result fetchResult(String address,android.net.Network network,Cancellation cancellation)throws IOException{
  return fetchResult(address,network,cancellation,null);
 }
 static Result fetchResult(String address,android.net.Network network,Cancellation cancellation,DnsSettings dns)throws IOException{
  URL url=validateUrl(address);
  okhttp3.Dns resolver=new SubscriptionDns(dns,network);
  okhttp3.OkHttpClient.Builder builder=new okhttp3.OkHttpClient.Builder()
   .dns(host->checkedAddresses(host,resolver))
   .proxy(Proxy.NO_PROXY).cookieJar(okhttp3.CookieJar.NO_COOKIES)
   .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
   .connectTimeout(15,java.util.concurrent.TimeUnit.SECONDS).readTimeout(15,java.util.concurrent.TimeUnit.SECONDS)
   .callTimeout(90,java.util.concurrent.TimeUnit.SECONDS);
  if(network!=null)builder.socketFactory(network.getSocketFactory());
  okhttp3.OkHttpClient client=builder.build();
  try{return fetchWithClient(address,url,client,cancellation);}finally{client.connectionPool().evictAll();client.dispatcher().executorService().shutdown();}
 }
 static Result fetchWithClient(String address,URL url,okhttp3.Call.Factory client)throws IOException{return fetchWithClient(address,url,client,null);}
 static Result fetchWithClient(String address,URL url,okhttp3.Call.Factory client,Cancellation cancellation)throws IOException{
  return fetchBoth(address,cancellation,compatibility->fetchWithIdentity(address,url,client,cancellation,compatibility));
 }
 private static Result fetchWithIdentity(String address,URL url,okhttp3.Call.Factory client,Cancellation cancellation,boolean compatibility)throws IOException{
  long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(90);
  for(int hop=0;hop<6;hop++){
   if(cancellation!=null)cancellation.check();
   if(System.nanoTime()>=deadline)throw new SocketTimeoutException();
   // An IP-literal route may not consult OkHttp Dns; enforce the policy here too.
   String host=url.getHost();
   if(host.matches("[0-9.]+")&&!publicAddress(InetAddress.getByName(host)))throw new IOException("Unsafe subscription address");
   okhttp3.Request request=identityHeaders(new okhttp3.Request.Builder().url(url),host,compatibility)
    .header("Accept-Encoding","identity").get().build();
   okhttp3.Call call=client.newCall(request);
   call.timeout().timeout(Math.max(1,deadline-System.nanoTime()),java.util.concurrent.TimeUnit.NANOSECONDS);
   if(cancellation!=null)cancellation.attach(call);
   try(okhttp3.Response response=call.execute()){
    int code=response.code();
    if(code>=300&&code<400){url=redirect(url,response.header("Location"));continue;}
    if(code!=200)throw new IOException("HTTP "+code);
    okhttp3.ResponseBody body=response.body();
    if(body==null)throw new IOException("Empty subscription");
    if(body.contentLength()>LIMIT)throw new IOException("Subscription too large");
    try(InputStream in=body.byteStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
     byte[] bytes=new byte[8192];int n;
     while((n=in.read(bytes))!=-1){
      if(cancellation!=null)cancellation.check();
      if(System.nanoTime()>=deadline)throw new SocketTimeoutException();
      if(out.size()+n>LIMIT)throw new IOException("Subscription too large");
      out.write(bytes,0,n);
     }
     return decodeResult(new String(out.toByteArray(),StandardCharsets.UTF_8),response.headers().toMultimap(),address);
    }
   }finally{if(cancellation!=null)cancellation.detach(call);}
  }
  throw new IOException("Too many redirects");
 }
}
