package pro.igla.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.LinkProperties;
import java.io.*;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/** Explicit UID-2000 diagnostics. Fixed read-only argv; no shell, arbitrary input,
 * writes, raw log exports, or changes to system routing or offload. */
final class GatewaySystemDiagnostics {
 private static final int LIMIT=1024*1024;
 private static final String[][] COMMANDS={
  {"/system/bin/dumpsys","-t","3","tethering","--short"},
  {"/system/bin/dumpsys","-t","3","connectivity","--short"},
  {"/system/bin/dumpsys","-t","3","netd"},
  {"/system/bin/ip","-4","rule","show"},
  {"/system/bin/ip","-6","rule","show"},
  {"/system/bin/ip","-4","route","show","table","all"},
  {"/system/bin/ip","-6","route","show","table","all"}
 };
 private static final class Capture{
  final String status,text;Capture(String status,String text){this.status=status;this.text=text;}
  boolean ok(){return "OK".equals(status);}
 }
 private static Capture capture(String[] argv){
  Process p=null;Thread drain=null;
  ByteArrayOutputStream buf=new ByteArrayOutputStream();
  java.util.concurrent.atomic.AtomicBoolean overflow=new java.util.concurrent.atomic.AtomicBoolean(),readFailed=new java.util.concurrent.atomic.AtomicBoolean();
  try{
   p=new ProcessBuilder(argv).redirectErrorStream(true).start();final Process process=p;
   drain=new Thread(()->{
    try(InputStream in=process.getInputStream()){
     byte[] bytes=new byte[8192];int n;
     while((n=in.read(bytes))!=-1){int room=LIMIT-buf.size();if(n>room)overflow.set(true);if(room>0)buf.write(bytes,0,Math.min(room,n));}
    }catch(IOException e){readFailed.set(true);}
   },"gateway-read-only-dump");drain.setDaemon(true);drain.start();
   if(!p.waitFor(4,TimeUnit.SECONDS))return new Capture("TIMEOUT","");
   drain.join(500);if(drain.isAlive())return new Capture("READ_TIMEOUT","");
   if(overflow.get())return new Capture("TRUNCATED","");
   if(readFailed.get())return new Capture("READ_ERROR","");
   String s=new String(buf.toByteArray(),StandardCharsets.UTF_8);
   String low=s.toLowerCase(Locale.ROOT);
   if(low.contains("permission denial")||low.contains("permission denied")||low.contains("operation not permitted"))return new Capture("DENIED","");
   if(low.contains("can't find service")||low.contains("service not found"))return new Capture("UNAVAILABLE","");
   if(low.contains("dump timeout")||low.contains("dump of service")&&low.contains("timed out"))return new Capture("TIMEOUT","");
   if(p.exitValue()!=0)return new Capture("EXIT_"+p.exitValue(),"");
   if(s.trim().isEmpty())return new Capture("EMPTY","");
   return new Capture("OK",s);
  }catch(InterruptedException e){Thread.currentThread().interrupt();return new Capture("INTERRUPTED","");}
  catch(Exception e){return new Capture("ERROR_"+e.getClass().getSimpleName(),"");}
  finally{if(p!=null){if(p.isAlive())p.destroyForcibly();try{p.getInputStream().close();}catch(IOException ignored){} }if(drain!=null&&drain.isAlive())drain.interrupt();}
 }
 private static Set<String> interfaces(){
  Set<String> names=new TreeSet<>();
  try{Enumeration<NetworkInterface> all=NetworkInterface.getNetworkInterfaces();if(all!=null)while(all.hasMoreElements()){
   String name=GatewaySystemSnapshot.safeIface(all.nextElement().getName());if(!"unknown".equals(name))names.add(name);
  }}catch(Exception ignored){}
  return names;
 }
 static String inspect(Context c){
  if(c==null||!GatewayCoreQaPolicy.deviceAllowed()||android.os.Process.myUid()!=2000)return "FAIL_DEVICE_DIAGNOSTIC_ONLY";
  for(String permission:new String[]{"TETHER_PRIVILEGED","NETWORK_SETTINGS"})if(c.checkSelfPermission("android.permission."+permission)!=0)return "FAIL_DEVICE_PERMISSION";
  String before=GatewayUpstreamProbe.inspect(c);
  if(!before.startsWith("CAPABILITIES | "))return "FAIL_SYSTEM_DIAGNOSTICS | "+before;
  Set<String> ifaces=interfaces();Capture[] results=new Capture[COMMANDS.length];
  ExecutorService executor=Executors.newFixedThreadPool(COMMANDS.length);
  try{
   List<Callable<Capture>> work=new ArrayList<>();for(String[] argv:COMMANDS)work.add(()->capture(argv));
   List<Future<Capture>> futures=executor.invokeAll(work,7,TimeUnit.SECONDS);
   for(int i=0;i<results.length;i++)try{results[i]=futures.get(i).get();}catch(Exception e){results[i]=new Capture("UNAVAILABLE","");}
  }catch(InterruptedException e){Thread.currentThread().interrupt();return "FAIL_SYSTEM_DIAGNOSTICS | interrupted=true";}
  finally{executor.shutdownNow();}
  String after=GatewayUpstreamProbe.inspect(c);
  String id=GatewayTunPolicy.field(before,"upstreamNetId"),end=GatewayTunPolicy.field(after,"upstreamNetId");
  String active=GatewayTunPolicy.field(before,"activeIfaces"),activeEnd=GatewayTunPolicy.field(after,"activeIfaces");
  boolean stable=id!=null&&!"unknown".equals(id)&&id.equals(end)&&active!=null&&!"unknown".equals(active)&&active.equals(activeEnd)
   &&GatewayTunPolicy.fieldTrue(before,"callbackClosed")&&GatewayTunPolicy.fieldTrue(after,"callbackClosed");
  String dumpPreference=results[0].ok()?GatewaySystemSnapshot.preference(results[0].text):"unknown";
  String dumpUp=results[0].ok()?GatewaySystemSnapshot.tetherUpstream(results[0].text,ifaces):"unknown";
  String dumpDown=results[0].ok()?GatewaySystemSnapshot.downstream(results[0].text,ifaces):"unknown";
  String report="SYSTEM_SNAPSHOT | readOnly=true | shellUid=2000 | snapshotEndpointsMatch="+stable
   +" | tetherDump="+results[0].status+" | connectivityDump="+results[1].status+" | netdDump="+results[2].status
   +" | preferenceDumpValue="+dumpPreference+" | preferenceRestoreVerified=false | dumpUpstreamIfaces="+dumpUp+" | dumpDownstreamIfaces="+dumpDown
   +" | "+(results[1].ok()&&stable?GatewaySystemSnapshot.network(results[1].text,id,ifaces):"dumpNetworkType=unknown | dumpNetworkIface=unknown")
   +" | ipv4RuleRead="+results[3].status+" | ipv6RuleRead="+results[4].status+" | ipv4RouteRead="+results[5].status+" | ipv6RouteRead="+results[6].status
   +" | "+(results[3].ok()?GatewaySystemSnapshot.ruleSummary(results[3].text,"v4",ifaces):"v4Rules=unknown")
   +" | "+(results[4].ok()?GatewaySystemSnapshot.ruleSummary(results[4].text,"v6",ifaces):"v6Rules=unknown")
   +" | "+(results[5].ok()?GatewaySystemSnapshot.routeSummary(results[5].text,"v4",ifaces):"v4Routes=unknown")
   +" | "+(results[6].ok()?GatewaySystemSnapshot.routeSummary(results[6].text,"v6",ifaces):"v6Routes=unknown")
   +" | upstreamMutation=false | gatewayEnabled=false | clientDatapathVerified=false | killSwitchVerified=false";
  String inventory;
  try{Context shell=GatewayUpstreamExperiment.shellContext(c);inventory=GatewayOfflineInventory.inspect(shell.getSystemService(ConnectivityManager.class),null);}
  catch(Exception e){inventory="inventoryStatus=ERROR_"+e.getClass().getSimpleName();}
  return report+"\nИнвентарь: "+inventory+"\nНачало: "+before+"\nКонец: "+after;
 }
 /** Refuse all unrecognized default routes, including routes on physical interfaces. */
 static boolean offlineRoutes(String owned){
  for(String family:new String[]{"-4","-6"}){
   Capture result=capture(new String[]{"/system/bin/ip",family,"route","show","table","all"});
   if("EMPTY".equals(result.status))continue;
   if(!result.ok()||!GatewaySystemSnapshot.offlineDefaults(result.text,owned))return false;
  }
  return true;
 }
 // Only these two fixed settings reads are available. No arbitrary keys or writes.
 static String airplaneSetting(){return radioSetting(new String[]{"/system/bin/settings","get","global","airplane_mode_on"});}
 static String bluetoothSetting(){return radioSetting(new String[]{"/system/bin/settings","get","global","bluetooth_on"});}
 private static String radioSetting(String[] argv){
  if(android.os.Process.myUid()!=2000||!GatewayOfflinePolicy.enabled())return "POLICY_DENIED";
  Capture c=capture(argv);
  return c.ok()?GatewayOfflinePolicy.binarySetting(c.text):c.status.toUpperCase(Locale.ROOT);
 }
 static String offlineRouteInventory(String owned){
  StringBuilder out=new StringBuilder();Set<String> names=interfaces();
  for(String family:new String[]{"-4","-6"}){
   Capture r=capture(new String[]{"/system/bin/ip",family,"route","show","table","all"});
   String key=family.equals("-4")?"v4":"v6";
   if(out.length()>0)out.append(" | ");
   out.append(key).append("OfflineRouteRead=").append(r.status);
   if(r.ok())out.append(" | ").append(GatewaySystemSnapshot.routeSummary(r.text,key,names))
     .append(" | ").append(key).append("OfflineDefaultsSafe=").append(GatewaySystemSnapshot.offlineDefaults(r.text,owned));
   else if("EMPTY".equals(r.status))out.append(" | ").append(key).append("OfflineDefaultsSafe=true");
   else out.append(" | ").append(key).append("OfflineDefaultsSafe=false");
  }
  return out.toString();
 }
 /** Fixed read-only preflight. Never installs rules, changes offload, starts a core
  * or enables tethering. No raw dumps are returned. */
 static String livePreflight(Context c){
  if(c==null||!GatewayOfflinePolicy.enabled()||android.os.Process.myUid()!=2000)return "LIVE_BLOCKED | blocker=POLICY_DENIED | gatewayEnabled=false";
  final String[][] args={
   {"/system/bin/dumpsys","-t","3","tethering"},
   {"/system/bin/iptables","-w","1","-S","FORWARD"},
   {"/system/bin/ip6tables","-w","1","-S","FORWARD"},
   {"/system/bin/cat","/proc/self/status"},
   {"/system/bin/cat","/proc/sys/net/ipv4/ip_forward"},
   {"/system/bin/cat","/proc/sys/net/ipv6/conf/all/forwarding"},
   {"/system/bin/settings","get","global","tether_offload_disabled"},
   {"/system/bin/device_config","get","connectivity","override_tether_enable_bpf_offload"}
  };
  Capture[] a=new Capture[args.length];ExecutorService e=Executors.newFixedThreadPool(args.length);
  try{
   List<Callable<Capture>> work=new ArrayList<>();for(String[] command:args)work.add(()->capture(command));
   List<Future<Capture>> futures=e.invokeAll(work,7,TimeUnit.SECONDS);
   for(int i=0;i<a.length;i++)try{a[i]=futures.get(i).get();}catch(Exception ignored){a[i]=new Capture("UNAVAILABLE","");}
  }catch(InterruptedException x){Thread.currentThread().interrupt();return "LIVE_BLOCKED | blocker=INTERRUPTED | gatewayEnabled=false";}
  finally{e.shutdownNow();}
  String cap="unknown";
  // Read the actual Shizuku UserService process status, not just the child command.
  try(BufferedReader in=new BufferedReader(new FileReader("/proc/self/status"))){
   StringBuilder b=new StringBuilder();String line;while((line=in.readLine())!=null&&b.length()<16384)b.append(line).append('\n');
   cap=GatewayLivePolicy.netAdmin(b.toString());
  }catch(Exception ignored){}
  String inv="inventoryStatus=UNKNOWN",down="unknown",up="unknown",active="unknown";
  try{
   Context shell=GatewayUpstreamExperiment.shellContext(c);
   ConnectivityManager cm=shell.getSystemService(ConnectivityManager.class);
   inv=GatewayOfflineInventory.inspect(cm,null,false);
   Network n=cm.getActiveNetwork();active=n==null?"none":"present";
   if(a[0].ok()){Set<String> names=interfaces();down=GatewaySystemSnapshot.downstream(a[0].text,names);up=GatewaySystemSnapshot.tetherUpstream(a[0].text,names);}
  }catch(Exception ignored){}
  String dump=a[0].ok()?a[0].text:null;
  String bpfConfig=a[7].ok()?a[7].text.trim():"unknown";
  if(!Arrays.asList("true","false","null").contains(bpfConfig))bpfConfig="unknown";
  return "LIVE_BLOCKED | readOnly=true | blocker="+GatewayLivePolicy.currentBlocker()
    +" | shellUid=2000 | capNetAdmin="+cap+" | childCapNetAdmin="+(a[3].ok()?GatewayLivePolicy.netAdmin(a[3].text):"unknown")
    +" | v4FilterRead="+a[1].status+" | v4ForwardPolicy="+GatewayLivePolicy.forwardPolicy(a[1].ok()?a[1].text:null)
    +" | v6FilterRead="+a[2].status+" | v6ForwardPolicy="+GatewayLivePolicy.forwardPolicy(a[2].ok()?a[2].text:null)
    +" | v4Forwarding="+(a[4].ok()?GatewayOfflinePolicy.binarySetting(a[4].text):"unknown")
    +" | v6Forwarding="+(a[5].ok()?GatewayOfflinePolicy.binarySetting(a[5].text):"unknown")
    +" | tetherDump="+a[0].status+" | hardwareOffloadObserved="+GatewayLivePolicy.hardware(dump)
    +" | bpfOffloadObserved="+GatewayLivePolicy.bpf(dump)
    +" | hardwareOffloadSetting="+(a[6].ok()?GatewayOfflinePolicy.binarySetting(a[6].text):"unknown")
    +" | bpfConfigOverride="+bpfConfig+" | activeNetwork="+active+" | downstream="+down+" | upstream="+up
    +" | independentFilterInstalled=false | fallbackPossible=true | ipv4LeakTest=NOT_RUN | ipv6LeakTest=NOT_RUN | dnsLeakTest=NOT_RUN"
    +" | vpnDisconnectTest=NOT_RUN | processDeathTest=NOT_RUN | liveSwitchTest=NOT_RUN | vpnForwarding=false | killSwitchVerified=false | gatewayEnabled=false"
    +"\nLive inventory: "+inv;
 }
 private GatewaySystemDiagnostics(){}
}
