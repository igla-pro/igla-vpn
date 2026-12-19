package pro.igla.vpn;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
/** Opt-in native output in the private cache; no network upload. */
final class CoreFileLog {
 static final long FILE_LIMIT=8L*1024*1024, READ_LIMIT=512L*1024;
 final File dir;final String engine;final File[] files;final String[] names;
 final ScheduledExecutorService guard=Executors.newSingleThreadScheduledExecutor();
 private boolean closed;private final int[] rotations;private String guardError="";
 static JSONObject configure(JSONObject log,boolean xray,File[] files,CallLogPolicy.Level level)throws JSONException{
  String value=level.name().toLowerCase(Locale.ROOT);
  if(xray)log.put("loglevel",value).put("access",files[0].getAbsolutePath()).put("error",files[1].getAbsolutePath());
  else log.put("level",level==CallLogPolicy.Level.WARNING?"warn":value).put("timestamp",true).put("disabled",false).put("output",files[0].getAbsolutePath());
  return log;
 }
 static CoreFileLog create(File cache,boolean xray)throws IOException{
  return create(cache,xray,"call-core-logs");
 }
 static CoreFileLog create(File cache,boolean xray,String subdirectory)throws IOException{
  File parent=new File(cache,subdirectory);
  if(!parent.isDirectory()&&!parent.mkdirs())throw new IOException("private log directory unavailable");
  // Only a new core session calls this after disposing the previous one.
  File[] previous=parent.listFiles();
  if(previous!=null)for(File old:previous){File[] children=old.listFiles();if(children!=null)for(File child:children)if(child.isFile())child.delete();old.delete();}
  File dir=new File(parent,UUID.randomUUID().toString());
  if(!dir.mkdir())throw new IOException("private session directory unavailable");
  return new CoreFileLog(dir,xray);
 }
 CoreFileLog(File dir,boolean xray){
  this.dir=dir;engine=xray?"Xray":"sing-box";
  names=xray?new String[]{"access","error"}:new String[]{"output"};
  files=new File[names.length];rotations=new int[names.length];
  for(int i=0;i<files.length;i++)files[i]=new File(dir,names[i]+".log");
  guard.scheduleWithFixedDelay(this::limit,1,1,TimeUnit.SECONDS);
 }
 private synchronized void limit(){
  if(closed)return;
  for(int i=0;i<files.length;i++)if(files[i].length()>FILE_LIMIT){
   try(RandomAccessFile r=new RandomAccessFile(files[i],"rw")){r.setLength(0);rotations[i]++;}
   catch(IOException e){guardError=e.getClass().getSimpleName();}
  }
 }
 synchronized Cursor cursor(){
  long[] lengths=new long[files.length];for(int i=0;i<files.length;i++)lengths[i]=files[i].length();
  return new Cursor(this,lengths,rotations.clone());
 }
 synchronized void close(){
  closed=true;guard.shutdownNow();for(File f:files)f.delete();dir.delete();
 }
 static final class Result{
  final List<CallLogPolicy.Entry> entries=new ArrayList<>();String info="";
 }
 static final class Cursor{
  final CoreFileLog owner;final long[] offsets;final int[] generations;
  Cursor(CoreFileLog o,long[] a,int[] g){owner=o;offsets=a;generations=g;}
  Result read(){return owner.read(this);}
 }
 static long readStart(long offset,long size,boolean reset){
  long start=reset||offset>size?0:Math.max(0,offset);
  return Math.max(start,size-READ_LIMIT);
 }
 private synchronized Result read(Cursor cursor){
  Result out=new Result();StringBuilder status=new StringBuilder(engine+" · прямой файл ядра");
  if(closed){out.info=status.append(": сеанс завершён, файл удалён").toString();return out;}
  for(int i=0;i<files.length;i++){
   File f=files[i];status.append("\n").append(names[i]).append(": ");
   if(!f.isFile()){status.append("не создан ядром");continue;}
   try(RandomAccessFile file=new RandomAccessFile(f,"r")){
    long size=file.length();boolean reset=cursor.generations[i]!=rotations[i]||cursor.offsets[i]>size;
    long start=readStart(cursor.offsets[i],size,reset);
    int count=(int)Math.min(READ_LIMIT,Math.max(0,size-start));byte[] data=new byte[count];file.seek(start);file.readFully(data);
    status.append("до ").append(cursor.offsets[i]).append(" Б, после ").append(size).append(" Б, прочитано ").append(count).append(" Б");
    if(reset||start>cursor.offsets[i])status.append(" · часть журнала могла быть потеряна");
    String raw=new String(data,StandardCharsets.UTF_8);
    int lines=0;
    for(String line:raw.split("\\r?\\n")){
     if(line.isEmpty())continue;
     if(++lines>6000){status.append(" · предел строк");break;}
     String lower=line.toLowerCase(Locale.ROOT);
     String severity=lower.contains("[error]")||lower.contains(" fatal ")?"E":lower.contains("[warning]")||lower.contains(" warn ")?"W":lower.contains("[debug]")?"D":"I";
     String tag=engine+"/"+names[i];
     out.entries.add(new CallLogPolicy.Entry("","","",severity,tag,CallLogPolicy.category(lower),line,"["+tag+"] "+line));
    }
   }catch(IOException e){status.append("ошибка чтения ").append(e.getClass().getSimpleName());}
  }
  if(!guardError.isEmpty())status.append("\nОграничитель: ").append(guardError);
  out.info=status.toString();return out;
 }
}
