package pro.igla.vpn;
import android.os.SystemClock;
import android.util.Log;
import org.json.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
/** Explicit opt-in; full process-local logcat, bounded memory and manual export only. */
final class CallLogDiagnostics {
 private static final String TAG="IglaCallQA";
 private static volatile long armedUntil;
 private static volatile CallLogPolicy.Level armedLevel=CallLogPolicy.Level.WARNING;
 private static volatile String sessionLevel="выключено",sessionEngine="";
 private static Capture capture;
 private static CoreFileLog coreFile;
 private static String fileStatus="не запрошен";
 private static boolean finishing;
 private static final java.time.format.DateTimeFormatter CLOCK=java.time.format.DateTimeFormatter.ofPattern("MM-dd HH:mm:ss.SSS",Locale.ROOT);
 private static String now(){return java.time.LocalDateTime.now().format(CLOCK);}
 private static final ArrayDeque<Snapshot> results=new ArrayDeque<>();
 private static final int MAX_ENTRIES=12000, MAX_CHARS=2_000_000, MAX_SNAPSHOTS=4;
 static final class Snapshot {
  final String engine,level,status;final long seconds;final boolean complete;final List<CallLogPolicy.Entry> entries;
  Snapshot(String e,String l,long s,boolean c,List<CallLogPolicy.Entry> a,String info){engine=e;level=l;seconds=s;complete=c;entries=Collections.unmodifiableList(new ArrayList<>(a));status=info;}
  String render(int filter){
   StringBuilder b=new StringBuilder(engine+" · "+level+" · "+seconds+" с · "+(complete?"интервал найден":"интервал неполный / недоступен")+"\n");
   int count=0;for(CallLogPolicy.Entry e:entries)if(e.matches(filter)){b.append(e.line()).append('\n');count++;}
   return b.append("Сообщений: ").append(count).append(" / ").append(entries.size()).append("\n").append(status).append("\nПолный текст доступных записей, без маскировки. Может содержать конфиденциальные данные. Отсутствие событий не доказывает отсутствие ошибки.").toString();
  }
 }
 static synchronized void arm(CallLogPolicy.Level l){armedLevel=l;armedUntil=SystemClock.elapsedRealtime()+10*60_000L;}
 static boolean armed(){return SystemClock.elapsedRealtime()<armedUntil;}
 static boolean logging(){return !sessionLevel.equals("выключено");}
 static String activeLevel(){return sessionLevel;}
 static synchronized String configure(android.content.Context context,String config,boolean xray)throws JSONException{
  if(coreFile!=null){coreFile.close();coreFile=null;}
  fileStatus="не запрошен";sessionLevel="выключено";sessionEngine=xray?"Xray":"sing-box";
  if(!armed())return config;
  JSONObject root=new JSONObject(config),log=root.optJSONObject("log");if(log==null){log=new JSONObject();root.put("log",log);}
  String value=armedLevel.name().toLowerCase(Locale.ROOT);
  if(xray)log.put("loglevel",value).put("access","none").put("error","");
  else log.put("level",armedLevel==CallLogPolicy.Level.WARNING?"warn":value).put("timestamp",true).put("disabled",false).remove("output");
  try{
   coreFile=CoreFileLog.create(context.getCacheDir(),xray);
   CoreFileLog.configure(log,xray,coreFile.files,armedLevel);
   fileStatus="настроен, запись проверяется";
  }catch(IOException|RuntimeException e){if(coreFile!=null){coreFile.close();coreFile=null;}fileStatus="недоступен: "+e.getClass().getSimpleName();}
  sessionLevel=armedLevel.name();armedUntil=0;Log.i(TAG,"CALL_LOG_ENABLED "+sessionEngine+" "+sessionLevel);return root.toString();
 }
 static synchronized void stopped(){sessionLevel="выключено";if(coreFile!=null){coreFile.close();coreFile=null;}fileStatus="сеанс завершён";Log.i(TAG,"CORE_STOPPED");}
 static synchronized boolean observing(){return capture!=null;}
 static synchronized void start(String activeEngine){
  if(capture!=null||finishing)return;
  Capture current=new Capture(activeEngine,sessionLevel);capture=current;current.start();
 }
 static synchronized List<Snapshot> snapshots(){return new ArrayList<>(results);}
 static synchronized void clear(){results.clear();}
 static String finish()throws Exception{
  final Capture current;
  synchronized(CallLogDiagnostics.class){current=capture;if(current==null||finishing)return "Наблюдение не запущено или завершается";finishing=true;}
  try{
   Snapshot snap=current.finish();
   synchronized(CallLogDiagnostics.class){results.addLast(snap);while(results.size()>MAX_SNAPSHOTS)results.removeFirst();}
   return snap.render(0);
  }finally{synchronized(CallLogDiagnostics.class){capture=null;finishing=false;}current.abort();}
 }
 private static final class Capture {
  final String engine,level,marker="CALL_WINDOW_"+UUID.randomUUID(),pid=Integer.toString(android.os.Process.myPid());
  final CoreFileLog.Cursor fileCursor;final String fileAtStart;
  final String wallStart=now();final long startElapsed=SystemClock.elapsedRealtime();
  final CallLogWindow live=new CallLogWindow(pid,marker,wallStart,MAX_ENTRIES,MAX_CHARS);
  final CountDownLatch done=new CountDownLatch(1);
  final ScheduledExecutorService timer=Executors.newSingleThreadScheduledExecutor();
  volatile Process process;volatile boolean abortRequested;volatile String failure="",wallEnd;
  volatile long endElapsed;volatile int exitCode=Integer.MIN_VALUE;
  Capture(String engine,String level){this.engine=engine;this.level=level;fileCursor=coreFile==null?null:coreFile.cursor();fileAtStart=fileStatus;}
  void start(){
   Log.i(TAG,marker);
   timer.schedule(()->{requestEnd();abort();},5,TimeUnit.MINUTES);
   new Thread(this::readLive,"igla-call-live").start();
  }
  synchronized void requestEnd(){
   if(wallEnd!=null)return;
   endElapsed=SystemClock.elapsedRealtime();wallEnd=now();live.requestEnd(wallEnd);
   Log.i(TAG,marker+"_END");
  }
  void abort(){abortRequested=true;Process p=process;if(p!=null)p.destroy();timer.shutdownNow();}
  private Process open(boolean dump)throws IOException{
   // -T keeps following logcat; -t reads a bounded snapshot and exits.
   return new ProcessBuilder("logcat",dump?"-t":"-T",dump?"3000":"1200","--pid="+pid,"-v","threadtime","*:V").redirectErrorStream(true).start();
  }
  void readLive(){
   try{
    Process p=open(false);process=p;
    if(abortRequested){p.destroy();return;}
    try(BufferedReader in=new BufferedReader(new InputStreamReader(p.getInputStream(),java.nio.charset.StandardCharsets.UTF_8))){
     String line;while((line=in.readLine())!=null){if(live.accept(line,now()))break;}
    }
    p.destroy();if(p.waitFor(1,TimeUnit.SECONDS))exitCode=p.exitValue();
   }catch(Exception e){failure=e.getClass().getSimpleName();}
   finally{Process p=process;if(p!=null)p.destroy();done.countDown();}
  }
  Snapshot finish()throws InterruptedException{
   requestEnd();
   if(!done.await(4,TimeUnit.SECONDS)){abort();done.await(1,TimeUnit.SECONDS);}
   CallLogWindow chosen=live;
   String info="Непрерывный захват · "+live.status()+(failure.isEmpty()?"":" · "+failure)+(exitCode==Integer.MIN_VALUE?"":" · exit "+exitCode);
   if(!live.complete()&&(!live.hasStart()||!live.hasEnd())){
    // Same proven short dump as earlier versions; never discard partial live data
    // merely because the second reader did not find the marker.
    CallLogWindow fallback=new CallLogWindow(pid,marker,wallStart,MAX_ENTRIES,MAX_CHARS);
    fallback.requestEnd(wallEnd);
    ScheduledExecutorService watchdog=Executors.newSingleThreadScheduledExecutor();
    Process p=null;
    try{
     p=open(true);final Process fp=p;watchdog.schedule(fp::destroy,4,TimeUnit.SECONDS);
     try(BufferedReader in=new BufferedReader(new InputStreamReader(p.getInputStream(),java.nio.charset.StandardCharsets.UTF_8))){
      String line;while((line=in.readLine())!=null){if(fallback.accept(line,now()))break;}
     }
     if(fallback.complete()||!live.complete()&&fallback.entries().size()>live.entries().size())chosen=fallback;
     info+="\nРезервный снимок · "+fallback.status()+(chosen==fallback?" · выбран":" · сохранён непрерывный захват");
    }catch(IOException e){info+="\nРезервный снимок: "+e.getClass().getSimpleName();}
    finally{if(p!=null)p.destroy();watchdog.shutdownNow();}
   }
   timer.shutdownNow();
   List<CallLogPolicy.Entry> merged=chosen.entries();
   if(fileCursor!=null){CoreFileLog.Result nativeResult=fileCursor.read();merged.addAll(nativeResult.entries);info+="\n"+nativeResult.info;}
   else info+="\nПрямой файл ядра: "+fileAtStart;
   return new Snapshot(engine,level,(endElapsed-startElapsed)/1000,chosen.complete(),merged,info);
  }
 }
 private CallLogDiagnostics(){}
}
