package pro.igla.vpn;

import android.content.*;
import android.net.Network;
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import org.json.*;
import okhttp3.*;

/** Provider data is isolated by routing preset; a failed update never replaces its snapshot. */
final class ProviderGeoStore {
 static final class Source {
  final String id,ip,site,key;
  final int hours;
  final SortedSet<String> ips=new TreeSet<>(),sites=new TreeSet<>();
  Source(String id,String ip,String site,int hours,RoutingSettings routing){
   this.id=id;this.ip=ip;this.site=site;this.hours=hours;
   List<RoutingSettings.Rule> rules=new ArrayList<>(routing.effectiveRules());rules.addAll(routing.activeUdpRules());
   for(RoutingSettings.Rule r:rules){if(r.kind==RoutingSettings.Kind.GEOIP)ips.add(r.value);if(r.kind==RoutingSettings.Kind.GEOSITE)sites.add(r.value);}
   key=SubscriptionMetadata.hash(id+"\n"+ip+"\n"+site+"\n"+ips+"\n"+sites);
  }
 }
 private static SharedPreferences prefs(Context c){return c.getSharedPreferences("provider_geo_v1",Context.MODE_PRIVATE);}
 private static JSONObject state(Context c,Source source){
  try{JSONObject j=new JSONObject(prefs(c).getString(source.id,"{}"));return source.key.equals(j.optString("key"))?j:new JSONObject();}
  catch(JSONException invalid){return new JSONObject();}
 }
 private static File directory(Context c,JSONObject j)throws IOException{
  String name=j.optString("dir");
  if(!name.matches("geo-provider-[a-f0-9]{16}-[a-f0-9-]{36}"))throw new IOException("Геобазы подписки ещё не загружены");
  File dir=new File(c.getFilesDir(),name);
  if(!dir.isDirectory())throw new IOException("Геобазы подписки отсутствуют");
  return dir;
 }
 static GeoStore.Snapshot open(Context c,Source source)throws IOException{
  JSONObject j=state(c,source);
  File dir=directory(c,j);JSONObject hashes=j.optJSONObject("hashes");
  if(hashes==null)throw new IOException("Нет контрольных сумм геобаз подписки");
  Map<String,String> map=new HashMap<>();
  for(Iterator<String> i=hashes.keys();i.hasNext();){String n=i.next();map.put(n,hashes.optString(n));}
  return new GeoStore.Snapshot(dir,false,map,true);
 }
 static boolean due(Context c,Source s,long now){
  JSONObject j=state(c,s);long last=j.optLong("checked",0);
  if(last<=0)return true;
  try{directory(c,j);}catch(IOException missing){return true;}
  return s.hours>0&&now-last>=s.hours*3600000L;
 }
 interface Gate { void check()throws IOException; }
 static synchronized void refresh(Context c,Source s,Network network,Subscription.Cancellation cancel,Gate gate)throws Exception{
  gate.check();
  if(!s.ips.isEmpty()&&s.ip.isEmpty()||!s.sites.isEmpty()&&s.site.isEmpty())throw new IOException("Для категории не указан URL геобазы подписки");
  JSONObject previous=state(c,s),hashes=new JSONObject();
  File old=null;try{old=directory(c,previous);}catch(IOException ignored){}
  File stage=Files.createTempDirectory(c.getFilesDir().toPath(),"geo-provider-stage-").toFile();
  try(Transport transport=new Transport(network,cancel)){
   for(String kind:Arrays.asList("geoip","geosite")){
    boolean ip=kind.equals("geoip");String url=ip?s.ip:s.site;
    if(url.isEmpty())continue;
    gate.check();
    File dest=new File(stage,kind+".dat");
    String side=transport.sha(url),prior=previous.optJSONObject("hashes")==null?"":previous.optJSONObject("hashes").optString(dest.getName());
    File priorFile=old==null?null:new File(old,dest.getName());
    if(side!=null&&side.equals(prior)&&priorFile!=null&&priorFile.isFile()&&priorFile.length()<=GeoStore.LIMIT&&side.equals(GeoStore.hash(priorFile)))
     Files.copy(priorFile.toPath(),dest.toPath());
    else transport.asset(url,dest);
    String actual=GeoStore.hash(dest);
    if(side!=null&&!side.equals(actual))throw new IOException("SHA-256 геобазы подписки не совпадает");
    hashes.put(dest.getName(),actual);
    ProviderGeoProto.convert(dest,stage,kind,ip?s.ips:s.sites,cancel);
   }
   File[] files=stage.listFiles();if(files==null||files.length==0)throw new IOException("Нет геобаз подписки");
   for(File f:files)if(!hashes.has(f.getName()))hashes.put(f.getName(),GeoStore.hash(f));
   gate.check();
   synchronized(ProfileCatalog.class){
    Source current=new ProfileCatalog(c).providerGeo(s.id);
    if(current==null||!current.key.equals(s.key))throw new IOException("Пресет изменён");
    if(old!=null&&previous.optJSONObject("hashes")!=null){
     JSONObject before=previous.optJSONObject("hashes");boolean same=before.length()==hashes.length();
     for(Iterator<String> it=hashes.keys();it.hasNext()&&same;){String f=it.next();File oldFile=new File(old,f);same=hashes.optString(f).equals(before.optString(f))&&oldFile.isFile()&&oldFile.length()<=GeoStore.LIMIT&&hashes.optString(f).equals(GeoStore.hash(oldFile));}
     if(same){previous.put("checked",System.currentTimeMillis());if(!prefs(c).edit().putString(s.id,previous.toString()).commit())throw new IOException("Не удалось сохранить дату обновления");return;}
    }
    String name="geo-provider-"+s.key.substring(0,16)+"-"+UUID.randomUUID();
    File target=new File(c.getFilesDir(),name);
    Files.move(stage.toPath(),target.toPath(),StandardCopyOption.ATOMIC_MOVE);
    JSONObject next=new JSONObject().put("key",s.key).put("dir",name).put("hashes",hashes).put("checked",System.currentTimeMillis());
    if(!prefs(c).edit().putString(s.id,next.toString()).commit())throw new IOException("Не удалось сохранить геобазы подписки");
   }
  }finally{File[] files=stage.listFiles();if(files!=null)for(File f:files)f.delete();stage.delete();}
 }
 private static final class Transport implements Closeable{
  final OkHttpClient client;final Subscription.Cancellation cancel;
  Transport(Network network,Subscription.Cancellation cancel){
   this.cancel=cancel;
   client=new OkHttpClient.Builder().dns(host->Subscription.checkedAddresses(host,h->Arrays.asList(network.getAllByName(h))))
    .socketFactory(network.getSocketFactory()).proxy(Proxy.NO_PROXY).cookieJar(CookieJar.NO_COOKIES)
    .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
    .connectTimeout(15,TimeUnit.SECONDS).readTimeout(20,TimeUnit.SECONDS).callTimeout(3,TimeUnit.MINUTES).build();
  }
  String sha(String url)throws IOException{
   URL u=Subscription.validateUrl(url);
   String address=u.getProtocol()+"://"+u.getAuthority()+u.getPath()+".sha256"+(u.getQuery()==null?"":"?"+u.getQuery());
   ByteArrayOutputStream out=new ByteArrayOutputStream();
   if(!download(address,1024,out,true))return null;
   String hash=new String(out.toByteArray(),java.nio.charset.StandardCharsets.US_ASCII).trim().toLowerCase(Locale.ROOT);
   if(!hash.matches("[a-f0-9]{64}"))throw new IOException("Некорректный SHA-256 геобазы подписки");
   return hash;
  }
  void asset(String url,File dest)throws IOException{
   try(FileOutputStream out=new FileOutputStream(dest)){download(url,GeoStore.LIMIT,out,false);out.getFD().sync();}
  }
  boolean download(String address,long limit,OutputStream out,boolean optional)throws IOException{
   URL url=Subscription.validateUrl(address);
   for(int redirects=0;redirects<5;redirects++){
    cancel.check();
    Call call=client.newCall(new Request.Builder().url(url).header("Accept-Encoding","identity").build());cancel.attach(call);
    try(Response response=call.execute()){
     int status=response.code();
     if(status>=300&&status<400){String next=response.header("Location");if(next==null)throw new IOException("Geo redirect missing");url=Subscription.validateUrl(new URL(url,next).toExternalForm());continue;}
     if(optional&&(status==404||status==410))return false;
     ResponseBody body=response.body();if(status!=200||body==null||body.contentLength()>limit)throw new IOException("Geo HTTP "+status);
     long size=0;try(InputStream in=body.byteStream()){byte[] buf=new byte[32768];for(int n;(n=in.read(buf))!=-1;){cancel.check();size+=n;if(size>limit)throw new IOException("Geo size limit");out.write(buf,0,n);}}
     if(size==0||body.contentLength()>=0&&size!=body.contentLength())throw new IOException("Incomplete geo asset");
     return true;
    }finally{cancel.detach(call);}
   }
   throw new IOException("Geo redirects exceeded");
  }
  @Override public void close(){client.connectionPool().evictAll();client.dispatcher().executorService().shutdown();}
 }
}
