package pro.igla.vpn;

import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;

/** Prepare complete generations out of view; atomically publish one pointer.
 * Running engines can continue to read any old directory until process restart. */
final class GeoUpdateStore {
 static final String POINTER="geo-current-v1.json",MANIFEST="catalog.json";
 private static final long TOTAL=128L*1024*1024;
 interface Fetch {void asset(GeoCatalog.Asset asset,File destination)throws IOException;}
 interface Publish {void commit(RunnableIO action)throws IOException;}
 interface RunnableIO {void run()throws IOException;}
 private static final class Pointer {
  final String current,previous;final long generation;
  Pointer(String c,String p,long g){current=c;previous=p;generation=g;}
 }
 private static boolean nameAllowed(String s){return s.matches("geo-catalog-[0-9]{10}-[a-f0-9]{32}");}
 private static Pointer read(File root)throws IOException{
  File file=new File(root,POINTER);
  if(!file.exists())return null;
  try{
   if(file.length()>4096)throw new IOException("Invalid geo pointer");
   JSONObject j=new JSONObject(new String(Files.readAllBytes(file.toPath()),StandardCharsets.UTF_8));
   String current=j.getString("current"),previous=j.optString("previous","");
   long g=j.getLong("generation");
   if(!nameAllowed(current)||!current.startsWith("geo-catalog-"+g+"-")||(!previous.isEmpty()&&!nameAllowed(previous))||current.equals(previous))
    throw new IOException("Invalid geo pointer");
   return new Pointer(current,previous,g);
  }catch(JSONException e){throw new IOException("Invalid geo pointer",e);}
 }
 private static GeoCatalog manifest(File dir)throws IOException{
  File f=new File(dir,MANIFEST);
  if(!f.isFile()||f.length()>GeoCatalog.MAX_BYTES)throw new IOException("Missing geo manifest");
  GeoCatalog c=GeoCatalog.parse(new String(Files.readAllBytes(f.toPath()),StandardCharsets.UTF_8));
  if(!dir.getName().startsWith("geo-catalog-"+c.generation+"-"))throw new IOException("Geo version mismatch");
  return c;
 }
 private static boolean valid(File file,String hash)throws IOException{
  return file.isFile()&&file.length()>0&&file.length()<=GeoStore.LIMIT&&hash.equals(GeoStore.hash(file));
 }
 private static GeoCatalog verified(File directory)throws IOException{
  GeoCatalog c=manifest(directory);long total=0;
  for(GeoCatalog.Asset a:c.assets.values()){
   File f=new File(directory,a.name);
   if(!valid(f,a.hash))throw new IOException("Geo checksum mismatch: "+a.name);
   total+=f.length();if(total>TOTAL)throw new IOException("Geo total limit");
  }
  return c;
 }
 private static GeoCatalog checked(File dir){try{return verified(dir);}catch(IOException invalid){return null;}}
 static String status(File root){
  try{Pointer p=read(root);return p==null?null:"Установлена версия каталога "+p.generation+" (проверяется при подключении)";}
  catch(IOException invalid){return "Каталог геобаз повреждён; требуется восстановление";}
 }
 static GeoStore.Snapshot open(File root)throws IOException{
  Pointer p;
  try{p=read(root);}catch(IOException bad){return null;}
  if(p==null)return null;
  for(String name:new String[]{p.current,p.previous}){
   if(name.isEmpty())continue;
   File dir=new File(root,name);GeoCatalog c=checked(dir);
   if(c!=null)return new GeoStore.Snapshot(dir,false,c.hashes());
  }
  return null; // caller attempts the original, pinned and independently validated snapshot
 }
 private static void write(File target,String s)throws IOException{
  try(FileOutputStream out=new FileOutputStream(target)){out.write(s.getBytes(StandardCharsets.UTF_8));out.getFD().sync();}
 }
 private static void delete(File dir){
  File[] children=dir.listFiles();if(children!=null)for(File child:children)child.delete();dir.delete();
 }
 // Called only in Application.onCreate, before any native core can open a snapshot.
 static synchronized void cleanup(File root){
  try{
   Pointer p=read(root);
   File[] all=root.listFiles();if(all==null)return;
   for(File dir:all)if(dir.isDirectory()&&(nameAllowed(dir.getName())||dir.getName().matches("geo-update-stage-[a-zA-Z0-9]+"))&&
      (p==null||(!dir.getName().equals(p.current)&&!dir.getName().equals(p.previous))))delete(dir);
  }catch(IOException ignored){/* Do not delete anything if the pointer cannot be read. */}
 }
 static synchronized boolean refresh(File root,GeoCatalog catalog,Fetch fetch,Publish publish)throws IOException{
  Pointer p=read(root);File current=p==null?null:new File(root,p.current);
  File previous=p==null||p.previous.isEmpty()?null:new File(root,p.previous);
  if(p!=null){
   if(catalog.generation<p.generation)throw new IOException("Geo rollback rejected");
   if(catalog.generation==p.generation){
    // Never accept changed content under an already-published generation.
    GeoCatalog old=manifest(current);
    if(!catalog.same(old))throw new IOException("Geo generation changed");
    if(checked(current)!=null){publish.commit(()->{});return false;}
   }
  }
  File legacy=new File(root,GeoStore.VERSION);
  File stage=Files.createTempDirectory(root.toPath(),"geo-update-stage-").toFile();
  File target=null,pointerTmp=null;
  boolean committed=false;
  try{
   long total=0;
   for(GeoCatalog.Asset a:catalog.assets.values()){
    File dest=new File(stage,a.name);
    File reusable=null;
    for(File dir:new File[]{current,previous,legacy}){
     if(dir!=null){File candidate=new File(dir,a.name);if(valid(candidate,a.hash)){reusable=candidate;break;}}
    }
    if(reusable!=null)Files.copy(reusable.toPath(),dest.toPath());else fetch.asset(a,dest);
    if(!valid(dest,a.hash))throw new IOException("Geo checksum mismatch: "+a.name);
    total+=dest.length();if(total>TOTAL)throw new IOException("Geo total limit");
   }
   write(new File(stage,MANIFEST),catalog.serialized);
   String name="geo-catalog-"+catalog.generation+"-"+UUID.randomUUID().toString().replace("-","");
   target=new File(root,name);
   Files.move(stage.toPath(),target.toPath(),StandardCopyOption.ATOMIC_MOVE);
   String keep="";
   if(current!=null&&checked(current)!=null)keep=current.getName();
   else if(previous!=null&&checked(previous)!=null)keep=previous.getName();
   JSONObject j;
   try{j=new JSONObject().put("current",name).put("previous",keep).put("generation",catalog.generation);}
   catch(JSONException e){throw new IOException(e);}
   pointerTmp=File.createTempFile("geo-pointer-",".tmp",root);
   write(pointerTmp,j.toString());
   final File tmp=pointerTmp;
   publish.commit(()->Files.move(tmp.toPath(),new File(root,POINTER).toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING));
   committed=true;return true;
  }finally{
   delete(stage);
   if(pointerTmp!=null)pointerTmp.delete();
   if(!committed&&target!=null)delete(target);
  }
 }
}
