package pro.igla.vpn;
import android.content.Context;
import android.os.SystemClock;
import android.util.Log;
import org.json.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
/** Opt-in short-lived warning logging; never export raw native logs or destinations. */
final class CallLogDiagnostics {
 private static final String TAG="IglaCallQA";
 private static volatile long armedUntil;
 private static volatile boolean sessionLogging;
 private static volatile String marker;
 private static volatile long started;
 static void arm(){armedUntil=SystemClock.elapsedRealtime()+10*60_000L;}
 static boolean armed(){return SystemClock.elapsedRealtime()<armedUntil;}
 static boolean logging(){return sessionLogging;}
 static String configure(String config,boolean xray)throws JSONException{
  sessionLogging=false;
  if(!xray||!armed())return config;
  JSONObject root=new JSONObject(config);JSONObject log=root.optJSONObject("log");if(log==null){log=new JSONObject();root.put("log",log);}
  log.put("loglevel","warning").put("access","none").put("error","");
  sessionLogging=true;armedUntil=0;Log.i(TAG,"XRAY_WARNING_ENABLED");return root.toString();
 }
 static void stopped(){sessionLogging=false;Log.i(TAG,"CORE_STOPPED");}
 static boolean observing(){return marker!=null;}
 static void start(){
  marker="CALL_WINDOW_"+UUID.randomUUID().toString();started=SystemClock.elapsedRealtime();
  Log.i(TAG,marker);
 }
 static String finish()throws Exception{
  String mark=marker;if(mark==null)return "Наблюдение не запущено";
  marker=null;long duration=SystemClock.elapsedRealtime()-started;
  Log.i(TAG,"CALL_WINDOW_END");
  Process p=new ProcessBuilder("logcat","-d","-t","1200","--pid="+android.os.Process.myPid(),"-v","brief").redirectErrorStream(true).start();
  ScheduledExecutorService watchdog=Executors.newSingleThreadScheduledExecutor();watchdog.schedule(()->p.destroy(),4,TimeUnit.SECONDS);
  int[] counts=new int[7];int lines=0;boolean found=false;boolean truncated=false;
  try(BufferedReader in=new BufferedReader(new InputStreamReader(p.getInputStream(),java.nio.charset.StandardCharsets.UTF_8))){
   String line;while((line=in.readLine())!=null){
    if(++lines>1500){truncated=true;break;}
    if(line.contains(mark)){found=true;continue;}if(!found)continue;
    if(line.contains("IglaCallQA")&&line.contains("CALL_WINDOW_END"))break;
    classify(line,counts);
   }
  }finally{p.destroy();watchdog.shutdownNow();}
  if(!found)return "Наблюдение "+(duration/1000)+" с · маркер недоступен (logcat ограничен или журнал переполнен). Нативные события не подтверждены.";
  return "Наблюдение "+(duration/1000)+" с · категории сообщений процесса igLA\n"+
   "UDP/XUDP: "+counts[0]+" · timeout/deadline: "+counts[1]+"\n"+
   "DNS/resolve: "+counts[2]+" · reset/closed/EOF: "+counts[3]+"\n"+
   "routing/dispatch: "+counts[4]+" · TUN/packet: "+counts[5]+"\n"+
   "warning/error: "+counts[6]+(truncated?" · журнал ограничен":"")+"\n"+
   "Это счётчики сообщений, не счётчики пакетов; категории могут пересекаться. Нулевые значения не доказывают отсутствие ошибки. Нативная библиотека может не публиковать предупреждения в logcat.";
 }
 static void classify(String raw,int[] n){
  String s=raw.toLowerCase(Locale.ROOT);
  if(s.contains("udp")||s.contains("xudp"))n[0]++;
  if(s.contains("timeout")||s.contains("timed out")||s.contains("deadline"))n[1]++;
  if(s.contains("dns")||s.contains("resolve"))n[2]++;
  if(s.contains("reset")||s.contains("closed")||s.contains("eof"))n[3]++;
  if(s.contains("routing")||s.contains("dispatch"))n[4]++;
  if(s.contains("tun")||s.contains("packet"))n[5]++;
  if(s.startsWith("w/")||s.startsWith("e/")||s.contains("[warning]")||s.contains("[error]"))n[6]++;
 }
 private CallLogDiagnostics(){}
}
