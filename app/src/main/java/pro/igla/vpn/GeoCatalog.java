package pro.igla.vpn;

import java.io.*;
import java.net.*;
import java.util.*;
import org.json.*;

/** Approved, complete immutable asset catalog. Trust boundary: project-owned HTTPS catalog. */
final class GeoCatalog {
 static final String URL="https://raw.githubusercontent.com/igla-pro/igla-vpn/qa/remerge-0.8/geo/catalog-v1.json";
 static final long MIN_GENERATION=2026121501L;
 static final int MAX_BYTES=32768;
 final long generation;
 final Map<String,Asset> assets;
 final String serialized;
 static final class Asset {
  final String name,url,hash;
  Asset(String n,String u,String h){name=n;url=u;hash=h;}
 }
 private GeoCatalog(long g,Map<String,Asset> a,String s){generation=g;assets=Collections.unmodifiableMap(a);serialized=s;}
 static GeoCatalog parse(String s)throws IOException{
  try {
   if(s.getBytes(java.nio.charset.StandardCharsets.UTF_8).length>MAX_BYTES)throw new IOException("Каталог геобаз слишком большой");
   JSONObject j=new JSONObject(s);
   if(j.length()!=3||j.getInt("schema")!=1)throw new IOException("Неизвестный формат каталога");
   long g=j.getLong("generation");
   if(g<MIN_GENERATION||g>9999999999L)throw new IOException("Некорректная версия каталога");
   Set<String> expected=GeoStore.assetNames();
   JSONArray rows=j.getJSONArray("assets");
   if(rows.length()!=expected.size())throw new IOException("Неполный комплект геобаз");
   Map<String,Asset> result=new LinkedHashMap<>();
   for(int i=0;i<rows.length();i++){
    JSONObject row=rows.getJSONObject(i);
    String name=row.getString("name"),url=row.getString("url"),hash=row.getString("sha256");
    if(row.length()!=3||!expected.remove(name)||!hash.matches("[a-f0-9]{64}")||!sourceAllowed(name,url))
     throw new IOException("Недопустимый файл каталога");
    result.put(name,new Asset(name,url,hash));
   }
   if(!expected.isEmpty())throw new IOException("Неполный комплект геобаз");
   return new GeoCatalog(g,result,j.toString());
  }catch(JSONException|IllegalArgumentException bad){throw new IOException("Некорректный каталог геобаз",bad);}
 }
 static boolean sourceAllowed(String name,String url){
  if(name.equals("geoip.dat"))return url.matches("https://github\\.com/v2fly/geoip/releases/download/[0-9]{12,14}/geoip\\.dat");
  if(name.equals("geosite.dat"))return url.matches("https://github\\.com/v2fly/domain-list-community/releases/download/[0-9]{12,14}/dlc\\.dat");
  if(!name.matches("geo(?:ip|site)-[a-z0-9-]+\\.srs"))return false;
  String repo=name.startsWith("geoip-")?"sing-geoip":"sing-geosite";
  return url.matches("https://raw\\.githubusercontent\\.com/SagerNet/"+repo+"/[0-9a-f]{40}/"+java.util.regex.Pattern.quote(name));
 }
 Map<String,String> hashes(){Map<String,String> m=new LinkedHashMap<>();for(Asset a:assets.values())m.put(a.name,a.hash);return m;}
 boolean same(GeoCatalog other){
  if(other==null||generation!=other.generation||!hashes().equals(other.hashes()))return false;
  for(Asset a:assets.values())if(!a.url.equals(other.assets.get(a.name).url))return false;
  return true;
 }
 static boolean transportAllowed(URL u,boolean catalog){
  if(!"https".equals(u.getProtocol())||u.getUserInfo()!=null||u.getRef()!=null||(u.getPort()!=-1&&u.getPort()!=443))return false;
  String host=u.getHost().toLowerCase(Locale.ROOT);
  if(catalog)return URL.equals(u.toExternalForm());
  return Arrays.asList("github.com","raw.githubusercontent.com","release-assets.githubusercontent.com","objects.githubusercontent.com").contains(host);
 }
}
