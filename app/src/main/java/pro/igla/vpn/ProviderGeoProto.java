package pro.igla.vpn;

import java.io.*;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;

/** Read the V2Ray GeoIPList/GeoSiteList protobuf format without loading the full database into RAM. */
final class ProviderGeoProto {
 private static long var(RandomAccessFile in,long end)throws IOException{
  long result=0;for(int shift=0;shift<64;shift+=7){if(in.getFilePointer()>=end)throw bad();int b=in.readUnsignedByte();if(shift==63&&(b&254)!=0)throw bad();result|=(long)(b&127)<<shift;if((b&128)==0)return result;}throw bad();
 }
 private static IOException bad(){return new IOException("Некорректный формат геобазы подписки");}
 private static long length(RandomAccessFile in,long end)throws IOException{long n=var(in,end),p=in.getFilePointer();if(n<0||n>end-p)throw bad();return p+n;}
 private static void skip(RandomAccessFile in,long end,int wire)throws IOException{
  switch(wire){case 0:var(in,end);return;case 2:in.seek(length(in,end));return;case 1:case 5:long p=in.getFilePointer()+(wire==1?8:4);if(p>end)throw bad();in.seek(p);return;default:throw bad();}
 }
 private static int tag(RandomAccessFile in,long end)throws IOException{long t=var(in,end);if(t<=0||t>Integer.MAX_VALUE||t>>>3==0)throw bad();return (int)t;}
 private static byte[] bytes(RandomAccessFile in,long end,int max)throws IOException{long stop=length(in,end),n=stop-in.getFilePointer();if(n>max)throw bad();byte[] b=new byte[(int)n];in.readFully(b);return b;}
 private static String str(RandomAccessFile in,long end,int max)throws IOException{
  try{return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes(in,end,max))).toString();}
  catch(java.nio.charset.CharacterCodingException e){throw bad();}
 }
 static void convert(File input,File stage,String kind,Set<String> required,Subscription.Cancellation cancel)throws Exception{
  boolean ip=kind.equals("geoip");Set<String> done=new HashSet<>();int entries=0;
  try(RandomAccessFile in=new RandomAccessFile(input,"r")){
   long end=in.length();
   while(in.getFilePointer()<end){
    cancel.check();int t=tag(in,end);if(t!=10){skip(in,end,t&7);continue;}
    if(++entries>100000)throw bad();
    long stop=length(in,end),start=in.getFilePointer();String category="";
    while(in.getFilePointer()<stop){int field=tag(in,stop);if(field==10)category=str(in,stop,256).toLowerCase(Locale.ROOT);else skip(in,stop,field&7);}
    if(required.contains(category)){
     if(!done.add(category))throw bad();
     in.seek(start);writeCategory(in,stop,new File(stage,kind+"-"+category+".json"),ip,cancel);
    }
    in.seek(stop);
   }
  }
  if(entries==0||!done.containsAll(required))throw new IOException("Геобаза подписки не содержит всех требуемых категорий");
 }
 private static void writeCategory(RandomAccessFile in,long end,File file,boolean ip,Subscription.Cancellation cancel)throws Exception{
  Map<String,JSONArray> values=new LinkedHashMap<>();boolean inverse=false;int count=0;long chars=0;
  while(in.getFilePointer()<end){
   int t=tag(in,end);
   if(t==24&&ip){inverse=var(in,end)!=0;continue;}
   if(t!=18){skip(in,end,t&7);continue;}
   cancel.check();if(++count>150000)throw bad();
   long stop=length(in,end);int type=0;String value=null;byte[] address=null;
   while(in.getFilePointer()<stop){
    int f=tag(in,stop);
    if(ip&&f==10)address=bytes(in,stop,16);
    else if(ip&&f==16||!ip&&f==8){long n=var(in,stop);if(n<0||n>128)throw bad();type=(int)n;}
    else if(!ip&&f==18)value=str(in,stop,4096);
    else skip(in,stop,f&7);
   }
   String key;
   if(ip){if(address==null||(address.length!=4&&address.length!=16)||type>address.length*8)throw bad();key="ip_cidr";value=(address.length==16?java.net.Inet6Address.getByAddress(null,address,-1):InetAddress.getByAddress(address)).getHostAddress()+"/"+type;}
   else{if(value==null||value.isEmpty()||type>3)throw bad();key=new String[]{"domain_keyword","domain_regex","domain_suffix","domain"}[type];}
   chars+=value.length();if(chars>8L*1024*1024)throw bad();
   if(!values.containsKey(key))values.put(key,new JSONArray());values.get(key).put(value);
  }
  if(values.isEmpty())throw bad();
  JSONArray rules=new JSONArray();
  for(Map.Entry<String,JSONArray> group:values.entrySet()){JSONObject rule=new JSONObject().put(group.getKey(),group.getValue());if(inverse)rule.put("invert",true);rules.put(rule);}
  byte[] data=new JSONObject().put("version",2).put("rules",rules).toString().getBytes(StandardCharsets.UTF_8);
  if(data.length>GeoStore.LIMIT)throw bad();
  try(FileOutputStream out=new FileOutputStream(file)){out.write(data);out.getFD().sync();}
 }
}
