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
 private static String marker,engine,level;private static long started;
 private static final ArrayDeque<Snapshot> results=new ArrayDeque<>();
 private static final int MAX_ENTRIES=12000, MAX_CHARS=2_000_000, MAX_SNAPSHOTS=4;
 static final class Snapshot {
  final String engine,level;final long seconds;final boolean complete;final List<CallLogPolicy.Entry> entries;
  Snapshot(String e,String l,long s,boolean c,List<CallLogPolicy.Entry> a){engine=e;level=l;seconds=s;complete=c;entries=Collections.unmodifiableList(new ArrayList<>(a));}
  String render(int filter){
   StringBuilder b=new StringBuilder(engine+" · "+level+" · "+seconds+" с · "+(complete?"интервал найден":"интервал неполный / недоступен")+"\n");
   int count=0;for(CallLogPolicy.Entry e:entries)if(e.matches(filter)){b.append(e.line()).append('\n');count++;}
   return b.append("Сообщений: ").append(count).append(" / ").append(entries.size()).append("\nПолный текст доступных записей, без маскировки. Может содержать конфиденциальные данные. Отсутствие событий не доказывает отсутствие ошибки.").toString();
  }
 }
 static synchronized void arm(CallLogPolicy.Level l){armedLevel=l;armedUntil=SystemClock.elapsedRealtime()+10*60_000L;}
 static boolean armed(){return SystemClock.elapsedRealtime()<armedUntil;}
 static boolean logging(){return !sessionLevel.equals("выключено");}
 static String activeLevel(){return sessionLevel;}
 static synchronized String configure(String config,boolean xray)throws JSONException{
  sessionLevel="выключено";sessionEngine=xray?"Xray":"sing-box";
  if(!armed())return config;
  JSONObject root=new JSONObject(config),log=root.optJSONObject("log");if(log==null){log=new JSONObject();root.put("log",log);}
  String value=armedLevel.name().toLowerCase(Locale.ROOT);
  if(xray)log.put("loglevel",value).put("access","none").put("error","");
  else log.put("level",armedLevel==CallLogPolicy.Level.WARNING?"warn":value).put("timestamp",true).put("disabled",false).remove("output");
  sessionLevel=armedLevel.name();armedUntil=0;Log.i(TAG,"CALL_LOG_ENABLED "+sessionEngine+" "+sessionLevel);return root.toString();
 }
 static void stopped(){sessionLevel="выключено";Log.i(TAG,"CORE_STOPPED");}
 static synchronized boolean observing(){return marker!=null;}
 static synchronized void start(String activeEngine){marker="CALL_WINDOW_"+UUID.randomUUID();engine=activeEngine;level=sessionLevel;started=SystemClock.elapsedRealtime();Log.i(TAG,marker);}
 static synchronized List<Snapshot> snapshots(){return new ArrayList<>(results);}
 static synchronized void clear(){results.clear();}
 static String finish()throws Exception{
  final String mark,e,l;final long duration;
  synchronized(CallLogDiagnostics.class){mark=marker;if(mark==null)return "Наблюдение не запущено";marker=null;e=engine;l=level;duration=SystemClock.elapsedRealtime()-started;}
  String end=mark+"_END";Log.i(TAG,end);
  Process p=new ProcessBuilder("logcat","-d","-t","16000","--pid="+android.os.Process.myPid(),"-v","threadtime").redirectErrorStream(true).start();
  ScheduledExecutorService watchdog=Executors.newSingleThreadScheduledExecutor();watchdog.schedule(p::destroy,5,TimeUnit.SECONDS);
  int lines=0,chars=0;boolean found=false,ended=false,limited=false;List<CallLogPolicy.Entry> entries=new ArrayList<>();
  String ownPid=Integer.toString(android.os.Process.myPid());
  try(BufferedReader in=new BufferedReader(new InputStreamReader(p.getInputStream(),java.nio.charset.StandardCharsets.UTF_8))){
   String line;while((line=in.readLine())!=null){
    if(++lines>17000){limited=true;break;}
    CallLogPolicy.Entry entry=CallLogPolicy.parse(line);
    if(entry==null||!ownPid.equals(entry.pid))continue;
    if(TAG.equals(entry.tag)&&end.equals(entry.detail)){ended=true;break;}
    if(TAG.equals(entry.tag)&&mark.equals(entry.detail)){found=true;continue;}if(!found)continue;
    if(entries.size()>=MAX_ENTRIES||chars+line.length()>MAX_CHARS){limited=true;continue;}
    entries.add(entry);chars+=line.length();
   }
  }finally{p.destroy();watchdog.shutdownNow();}
  Snapshot snap=new Snapshot(e,l,duration/1000,found&&ended&&!limited,entries);
  synchronized(CallLogDiagnostics.class){results.addLast(snap);while(results.size()>MAX_SNAPSHOTS)results.removeFirst();}
  return snap.render(0);
 }
 private CallLogDiagnostics(){}
}
