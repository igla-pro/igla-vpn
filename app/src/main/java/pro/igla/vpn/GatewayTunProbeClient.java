package pro.igla.vpn;

import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import rikka.shizuku.Shizuku;
import java.util.function.Consumer;

/** Separate bounded startup, handshake and TUN phases; no arbitrary commands. */
final class GatewayTunProbeClient implements AutoCloseable {
 private final Handler main=new Handler(Looper.getMainLooper());
 private final Shizuku.UserServiceArgs args;
 private final Consumer<String> progress,done;
 private volatile boolean closed;private boolean connected,systemDiagnostics,offlineExperiment,offlineReset,offlineXray,offlineComplex,livePreflight;
 void setOfflineExperiment(boolean reset){if(started!=0||!upstreamCaps||!GatewayOfflinePolicy.enabled())throw new SecurityException("Offline diagnostic only");offlineExperiment=true;offlineReset=reset;}
 void setOfflineComplex(){setOfflineXray();offlineComplex=true;}
 void setOfflineXray(){setOfflineExperiment(false);offlineXray=true;}
 void setLivePreflight(){setSystemDiagnostics();livePreflight=true;}
 void setSystemDiagnostics(){if(started!=0||!upstreamCaps||!GatewayCoreQaPolicy.deviceAllowed())throw new SecurityException("Device diagnostic only");systemDiagnostics=true;}
 private final boolean network,upstreamCaps,upstreamExperiment,packetProbe;
 private final Context appContext;
 private GatewayTunPolicy.Phase phase=GatewayTunPolicy.Phase.BIND;
 private long started;
 interface CoreFixture { String run(Context context,android.os.ParcelFileDescriptor fd,java.util.concurrent.Callable<String> exchange)throws Exception; }
 private CoreFixture coreFixture;
 private GatewaySharingController sharing;private int recoverType=-1;
 void setSharing(GatewaySharingController c){setExternalProfile(c.first.profile);sharing=c;}
 void setSharingRecovery(int type){if(started!=0||!GatewayOfflinePolicy.enabled()||!GatewaySharingPolicy.validType(type))throw new SecurityException("Recovery policy");recoverType=type;}
 private Profile onlineProfile,externalProfile;private boolean onlineIpv4Only;private volatile boolean externalCancelled,manualStop;private boolean manualMode,manualSing;private volatile IBinder externalBinder;
 void setExternalProfile(Profile p){if(started!=0||!upstreamCaps||!GatewayOfflinePolicy.enabled())throw new SecurityException("External diagnostic only");externalProfile=java.util.Objects.requireNonNull(p);}
 void setManualProfile(Profile p,boolean sing){setExternalProfile(p);manualMode=true;manualSing=sing;}
 void stopManual(){manualStop=true;}
 void cancelExternal(){externalCancelled=true;IBinder b=externalBinder;if(b!=null)new Thread(()->{try{call(b,GatewayTunProbeService.EXTERNAL_CANCEL);}catch(Exception ignored){}},"igla-external-cancel").start();}
 void setOnlineProfile(Profile profile){if(started!=0||!packetProbe||!GatewayCoreQaPolicy.deviceAllowed())throw new SecurityException("Device QA only");onlineProfile=java.util.Objects.requireNonNull(profile);}
 void setOnlineIpv4Only(){if(started!=0||onlineProfile==null)throw new SecurityException("Online QA only");onlineIpv4Only=true;}
 private String fixtureEngine="";
 void setCoreFixture(String engine,CoreFixture fixture){if(started!=0||!packetProbe||!GatewayCoreQaPolicy.allowed()||!("Xray".equals(engine)||"sing-box".equals(engine)))throw new SecurityException("Core fixture only");coreFixture=java.util.Objects.requireNonNull(fixture);fixtureEngine=engine;}
 private final Runnable timeout=()->finish(GatewayTunPolicy.timeout(phase)+" | завершение сервиса запрошено");
 private final ServiceConnection connection=new ServiceConnection(){
  @Override public void onServiceConnected(ComponentName n,IBinder binder){
   main.post(()->{
    if(closed||connected)return;
    connected=true;advance(GatewayTunPolicy.Phase.HANDSHAKE);
    runCall(binder,GatewayTunProbeService.HANDSHAKE,report->{
     if(!"HANDSHAKE_OK | UID=2000".equals(report)){finish(report);return;}
     advance((upstreamExperiment||packetProbe||systemDiagnostics||offlineExperiment||externalProfile!=null||recoverType>=0)?GatewayTunPolicy.Phase.UPSTREAM_QA:network?GatewayTunPolicy.Phase.NETWORK:GatewayTunPolicy.Phase.TUN);
     if(recoverType>=0)runCall(binder,recoverType==0?GatewayTunProbeService.RECOVER_WIFI:GatewayTunProbeService.RECOVER_USB,GatewayTunProbeClient.this::finish);else if(sharing!=null)runSharing(binder);else if(manualMode)runManual(binder);else if(externalProfile!=null)runExternal(binder);else if(offlineXray)runOfflineXray(binder);else if(offlineExperiment)runCall(binder,offlineReset?GatewayTunProbeService.OFFLINE_RESET:GatewayTunProbeService.OFFLINE_UPSTREAM,GatewayTunProbeClient.this::finish);else if(systemDiagnostics)runCall(binder,livePreflight?GatewayTunProbeService.LIVE_PREFLIGHT:GatewayTunProbeService.SYSTEM_DIAGNOSTICS,GatewayTunProbeClient.this::finish);else if(onlineProfile!=null)runOnline(binder);else if(packetProbe)runPacket(binder);else if(upstreamExperiment)runCall(binder,GatewayTunProbeService.UPSTREAM_EXPERIMENT,GatewayTunProbeClient.this::finish);else if(upstreamCaps)runCall(binder,GatewayTunProbeService.UPSTREAM_CAPS,GatewayTunProbeClient.this::finish);else if(network)runNetwork(binder);else runCall(binder,GatewayTunProbeService.PROBE,GatewayTunProbeClient.this::finish);
    });
   });
  }
  @Override public void onServiceDisconnected(ComponentName n){main.post(()->finish("FAIL_DISCONNECTED_"+phase.name()));}
 };
 GatewayTunProbeClient(Context context,Consumer<String> progress,Consumer<String> done){
  this(context,false,progress,done);
 }
 GatewayTunProbeClient(Context context,boolean network,Consumer<String> progress,Consumer<String> done){
  this(context,network,false,progress,done);
 }
 GatewayTunProbeClient(Context context,boolean network,boolean upstreamCaps,Consumer<String> progress,Consumer<String> done){
  this(context,network,upstreamCaps,false,progress,done);
 }
 GatewayTunProbeClient(Context context,boolean network,boolean upstreamCaps,boolean upstreamExperiment,Consumer<String> progress,Consumer<String> done){
  this(context,network,upstreamCaps,upstreamExperiment,false,progress,done);
 }
 GatewayTunProbeClient(Context context,boolean network,boolean upstreamCaps,boolean upstreamExperiment,boolean packetProbe,Consumer<String> progress,Consumer<String> done){
  this.packetProbe=packetProbe;this.network=network;this.upstreamCaps=upstreamCaps;this.upstreamExperiment=upstreamExperiment;this.progress=progress;this.done=done;this.appContext=context.getApplicationContext();
  args=new Shizuku.UserServiceArgs(new ComponentName(context,GatewayTunProbeService.class))
   // Shizuku keys connections by package + tag. A late death callback from
   // a destroyed session must never terminate the next session's bind.
   .tag(GatewayTunPolicy.newSessionTag(network))
   .processNameSuffix(network?"gateway_network":"gateway_tun").daemon(false).version(10);
 }
 private void advance(GatewayTunPolicy.Phase next){
  phase=next;main.removeCallbacks(timeout);
  main.postDelayed(timeout,sharing!=null&&next==GatewayTunPolicy.Phase.UPSTREAM_QA?165000:externalProfile!=null&&next==GatewayTunPolicy.Phase.UPSTREAM_QA?365000:onlineProfile!=null&&next==GatewayTunPolicy.Phase.UPSTREAM_QA?195000:offlineExperiment&&next==GatewayTunPolicy.Phase.UPSTREAM_QA?(offlineComplex?365000:150000):GatewayTunPolicy.timeoutMs(next));
  progress.accept("выполняется | "+phase.name()+" | "+elapsed()+" ms");
 }
 private long elapsed(){return SystemClock.elapsedRealtime()-started;}
 void start(){
  started=SystemClock.elapsedRealtime();advance(GatewayTunPolicy.Phase.BIND);
  try{Shizuku.bindUserService(args,connection);}catch(RuntimeException e){finish("FAIL_START | "+e.getClass().getSimpleName());}
 }
 private void runCall(IBinder binder,int code,Consumer<String> completed){
  final GatewayTunPolicy.Phase requested=phase;
  Thread worker=new Thread(()->{
   String report;
   Parcel in=Parcel.obtain(),out=Parcel.obtain();
   try{
    in.writeInterfaceToken(GatewayTunProbeService.DESCRIPTOR);
    if(!binder.transact(code,in,out,0))throw new IllegalStateException("Unknown transaction");
    out.readException();report=out.readString();
    if(report==null)report="FAIL_EMPTY_"+requested.name();
   }catch(Exception e){report="FAIL_BINDER_"+requested.name()+" | "+e.getClass().getSimpleName();}
   finally{out.recycle();in.recycle();}
   final String result=report;
   main.post(()->{if(!closed&&phase==requested)completed.accept(result);});
  },"igla-gateway-"+requested.name());
  worker.start();
 }
 private static String call(IBinder binder,int code)throws Exception{return call(binder,code,null);}
 private static String call(IBinder binder,int code,IBinder check)throws Exception{return call(binder,code,check,null);}
 private static String call(IBinder binder,int code,IBinder check,GatewayAttachedSession session)throws Exception{
  Parcel in=Parcel.obtain(),out=Parcel.obtain();
  try{in.writeInterfaceToken(GatewayTunProbeService.DESCRIPTOR);
   if(check!=null)in.writeStrongBinder(check);
   if(session!=null){session.vpn.writeToParcel(in,0);session.physical.writeToParcel(in,0);}
   if(!binder.transact(code,in,out,0))throw new IllegalStateException("Unknown transaction");
   out.readException();String report=out.readString();
   if(report==null)throw new IllegalStateException("Empty response");return report;
  }finally{out.recycle();in.recycle();}
 }
 private static boolean vpnPresent(android.net.ConnectivityManager cm){
  for(android.net.Network n:cm.getAllNetworks()){
   android.net.NetworkCapabilities c=cm.getNetworkCapabilities(n);
   if(c!=null&&c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN))return true;
  }
  return false;
 }
 private IBinder ownerCheck(){
  return new android.os.Binder(){
   @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws android.os.RemoteException{
    if(code!=GatewayCombinedPolicy.OWNER_CHECK)return super.onTransact(code,data,reply,flags);
    data.enforceInterface(GatewayCombinedPolicy.OWNER_CHECK_DESCRIPTOR);
    if(android.os.Binder.getCallingUid()!=2000)throw new SecurityException("Shell caller required");
    android.net.Network network=android.net.Network.CREATOR.createFromParcel(data);String iface=data.readString();
    if(data.dataAvail()!=0)throw new SecurityException("Unexpected owner check parameters");
    boolean verified=false;long identity=android.os.Binder.clearCallingIdentity();
    try{
     if(!closed&&sharing!=null&&sharing.attached!=null&&iface!=null){
      GatewayAttachedSession s=sharing.attached;verified=s.vpn.equals(network)&&s.iface.equals(iface)&&s.valid(appContext);
     }else if(!closed&&sharing!=null&&sharing.combined&&!sharing.stopped()&&GatewaySharingService.combinedActive&&iface!=null){
      android.net.ConnectivityManager cm=appContext.getSystemService(android.net.ConnectivityManager.class);
      android.net.NetworkCapabilities caps=cm.getNetworkCapabilities(network);
      android.net.LinkProperties lp=cm.getLinkProperties(network);
      verified=lp!=null&&iface.equals(lp.getInterfaceName())&&GatewayCombinedPolicy.ownVpn(true,caps,lp,android.os.Process.myUid());
     }
    }catch(RuntimeException e){GatewayDiagnostics.failure("owner check app",e);}
    finally{android.os.Binder.restoreCallingIdentity(identity);}
    reply.writeNoException();reply.writeInt(verified?1:0);return true;
   }
  };
 }
 private void runSharing(IBinder binder){
  externalBinder=binder;
  new Thread(()->{
   if(sharing.stopped()){main.post(()->finish("FAIL_SHARING_STOPPED_BEFORE_START"));return;}
   java.util.concurrent.FutureTask<String> shell=new java.util.concurrent.FutureTask<>(()->call(binder,sharing.attached!=null?(sharing.type==0?GatewayTunProbeService.ATTACHED_WIFI:GatewayTunProbeService.ATTACHED_USB):sharing.combined?(sharing.type==0?GatewayTunProbeService.COMBINED_WIFI:GatewayTunProbeService.COMBINED_USB):(sharing.type==0?GatewayTunProbeService.SHARING_WIFI:GatewayTunProbeService.SHARING_USB),sharing.combined||sharing.attached!=null?ownerCheck():null,sharing.attached));
   new Thread(shell,"igla-sharing-shell").start();
   String core="FAIL_SHARING_CORE_NOT_STARTED",report="FAIL_SHARING_NO_REPORT";boolean ok=false;
   try(android.os.ParcelFileDescriptor fd=coreFd(binder,GatewayTunProbeService.EXTERNAL_FD)){
    java.util.concurrent.Callable<String> observe=()->{if(closed||externalCancelled||shell.isDone()||!binder.isBinderAlive())return "EXTERNAL_GUARD_FAIL";return call(binder,GatewayTunProbeService.EXTERNAL_OBSERVE);};
    java.util.concurrent.Callable<String> proof=()->{String observed=observe.call();if(!observed.startsWith("EXTERNAL_GUARD_OK | ")){GatewayDiagnostics.note("proof guard "+observed);throw new SecurityException("MANUAL_UPSTREAM_LOST");}String result=call(binder,GatewayTunProbeService.EXTERNAL_CORE_PROBE);GatewayDiagnostics.note("proof "+result);return result;};
    java.util.concurrent.Callable<String> trip=()->call(binder,GatewayTunProbeService.SHARING_TRIP);
    java.lang.reflect.Method m=Class.forName("pro.igla.vpn.GatewaySharingCore").getDeclaredMethod("run",Context.class,android.os.ParcelFileDescriptor.class,GatewaySharingController.class,java.util.concurrent.Callable.class,java.util.concurrent.Callable.class,java.util.concurrent.Callable.class,java.util.function.Consumer.class);
    core=(String)m.invoke(null,appContext,fd,sharing,observe,proof,trip,(java.util.function.Consumer<String>)r->main.post(()->{if(!closed){if(r.startsWith("SHARING_READY")||r.startsWith("SHARING_UNVERIFIED")||r.startsWith("SHARING_HEALTH_WARNING")||r.startsWith("SHARING_RECOVERING"))main.removeCallbacks(timeout);progress.accept(r);}}));
    ok=!externalCancelled&&core.startsWith("SHARING_CORE_CLOSED | ");
   }catch(Exception e){Throwable t=e instanceof java.lang.reflect.InvocationTargetException&&e.getCause()!=null?e.getCause():e;GatewayDiagnostics.failure("sharing core",t);core="FAIL_SHARING_CORE | exception="+t.getClass().getSimpleName()+" | coreReason="+GatewayExternalPolicy.safeFailure(t);}
   finally{try{if(!"EXTERNAL_ACK".equals(call(binder,ok?GatewayTunProbeService.EXTERNAL_OK:GatewayTunProbeService.EXTERNAL_FAIL)))ok=false;}catch(Exception e){ok=false;}}
   try{report=shell.get(60,java.util.concurrent.TimeUnit.SECONDS);}catch(Exception e){report="FAIL_SHARING_REPORT | error="+e.getClass().getSimpleName();}
   final String result=(ok&&report.startsWith("SHARING_SESSION_CLOSED")&&GatewaySharingPolicy.cleanupConfirmed(report)?"SHARING_STOPPED":"FAIL_SHARING")+" | "+report+" | appCoreResult="+core+" | productionKillSwitch=false";
   main.post(()->{if(!closed)finish(result);});
  },"igla-sharing-app").start();
 }
 private void runManual(IBinder binder){
  externalBinder=binder;
  new Thread(()->{
   if(externalCancelled||manualStop){main.post(()->finish("FAIL_MANUAL_CANCELLED_BEFORE_START"));return;}
   java.util.concurrent.FutureTask<String> shell=new java.util.concurrent.FutureTask<>(()->call(binder,GatewayTunProbeService.MANUAL_RUN));
   new Thread(shell,"igla-manual-shell").start();
   String core="FAIL_MANUAL_CORE_NOT_STARTED",report="FAIL_MANUAL_NO_REPORT";boolean ok=false;
   try(android.os.ParcelFileDescriptor fd=coreFd(binder,GatewayTunProbeService.EXTERNAL_FD)){
    java.util.concurrent.Callable<String> observe=()->{if(closed||externalCancelled||shell.isDone()||!binder.isBinderAlive())return "EXTERNAL_GUARD_FAIL";return call(binder,GatewayTunProbeService.EXTERNAL_OBSERVE);};
    java.util.concurrent.Callable<String> proof=()->{if(!"EXTERNAL_GUARD_OK".equals(observe.call()))throw new SecurityException("Manual cancelled");return call(binder,GatewayTunProbeService.EXTERNAL_CORE_PROBE);};
    java.lang.reflect.Method m=Class.forName("pro.igla.vpn.GatewayManualFixture").getDeclaredMethod("run",Context.class,android.os.ParcelFileDescriptor.class,Profile.class,boolean.class,java.util.concurrent.Callable.class,java.util.concurrent.Callable.class,java.util.function.BooleanSupplier.class,java.util.function.Consumer.class);
    core=(String)m.invoke(null,appContext,fd,externalProfile,manualSing,observe,proof,(java.util.function.BooleanSupplier)()->manualStop,(java.util.function.Consumer<String>)r->main.post(()->{if(!closed)progress.accept(r);}));
    ok=!externalCancelled&&core.startsWith("MANUAL_CORE_CLOSED | ");
   }catch(Exception e){Throwable t=e instanceof java.lang.reflect.InvocationTargetException&&e.getCause()!=null?e.getCause():e;core="FAIL_MANUAL_CORE | exception="+t.getClass().getSimpleName()+" | coreReason="+GatewayExternalPolicy.safeFailure(t);}
   finally{try{if(!"EXTERNAL_ACK".equals(call(binder,ok?GatewayTunProbeService.EXTERNAL_OK:GatewayTunProbeService.EXTERNAL_FAIL)))ok=false;}catch(Exception e){ok=false;}}
   try{report=shell.get(60,java.util.concurrent.TimeUnit.SECONDS);}catch(Exception e){report="FAIL_MANUAL_REPORT | error="+e.getClass().getSimpleName();}
   boolean clean=ok&&report.startsWith("MANUAL_SESSION_CLOSED | ")&&GatewayTunPolicy.fieldTrue(report,"cleanupComplete")&&GatewayTunPolicy.fieldTrue(report,"tetherStopped");
   final String result=(clean?"MANUAL_EXPERIMENT_COMPLETE":"FAIL_MANUAL_EXPERIMENT")+" | "+report+" | appCoreResult="+core+" | externalClientDatapathVerified=false | productionKillSwitch=false | gatewayEnabled=false";
   main.post(()->{if(!closed&&phase==GatewayTunPolicy.Phase.UPSTREAM_QA)finish(result);});
  },"igla-manual-app").start();
 }
 private void runExternal(IBinder binder){
  externalBinder=binder;
  new Thread(()->{
   if(externalCancelled){main.post(()->finish("FAIL_EXTERNAL_CANCELLED_BEFORE_START"));return;}
   java.util.concurrent.FutureTask<String> shell=new java.util.concurrent.FutureTask<>(()->call(binder,GatewayTunProbeService.EXTERNAL_RUN));
   new Thread(shell,"igla-external-shell").start();
   String core="FAIL_EXTERNAL_CORE_NOT_STARTED",report="FAIL_EXTERNAL_NO_REPORT";boolean ok=false;
   try(android.os.ParcelFileDescriptor fd=coreFd(binder,GatewayTunProbeService.EXTERNAL_FD)){
    java.util.concurrent.Callable<String> observe=()->{if(closed||externalCancelled||shell.isDone()||!binder.isBinderAlive())return "EXTERNAL_GUARD_FAIL";return call(binder,GatewayTunProbeService.EXTERNAL_OBSERVE);};
    java.util.concurrent.Callable<String> proof=()->{if(!"EXTERNAL_GUARD_OK".equals(observe.call()))throw new SecurityException("External cancelled");return call(binder,GatewayTunProbeService.EXTERNAL_CORE_PROBE);};
    java.lang.reflect.Method m=Class.forName("pro.igla.vpn.GatewayExternalFixture").getDeclaredMethod("run",Context.class,android.os.ParcelFileDescriptor.class,Profile.class,java.util.concurrent.Callable.class,java.util.concurrent.Callable.class);
    core=(String)m.invoke(null,appContext,fd,externalProfile,observe,proof);
    ok=!externalCancelled&&core.startsWith("CORE_EXTERNAL_OK | ");
   }catch(Exception e){Throwable t=e instanceof java.lang.reflect.InvocationTargetException&&e.getCause()!=null?e.getCause():e;core="FAIL_EXTERNAL_CORE | "+t.getClass().getSimpleName();}
   finally{try{if(!"EXTERNAL_ACK".equals(call(binder,ok?GatewayTunProbeService.EXTERNAL_OK:GatewayTunProbeService.EXTERNAL_FAIL)))ok=false;}catch(Exception e){ok=false;}}
   try{report=shell.get(320,java.util.concurrent.TimeUnit.SECONDS);}catch(Exception e){report="FAIL_EXTERNAL_REPORT | error="+e.getClass().getSimpleName();}
   boolean pass=ok&&report.startsWith("PASS_EXTERNAL_SESSION | ")&&GatewayTunPolicy.fieldTrue(report,"cleanupComplete")&&GatewayTunPolicy.fieldTrue(report,"tetherStopped");
   String audit;try{audit=call(binder,GatewayTunProbeService.LIVE_PREFLIGHT);}catch(Exception e){audit="LIVE_BLOCKED | blocker=AUDIT_UNAVAILABLE";}
   final String result=(pass?"PASS_EXTERNAL_IPV4_DIAGNOSTIC":"FAIL_EXTERNAL_IPV4_DIAGNOSTIC")+" | "+report+" | appCoreResult="+core+" | clientAck="+ok+" | independentClientIsolationVerified=false | gatewayEnabled=false | productionKillSwitch=false\n"+audit;
   main.post(()->{if(!closed&&phase==GatewayTunPolicy.Phase.UPSTREAM_QA)finish(result);});
  },"igla-external-app").start();
 }
 private void runOnline(IBinder binder){
  new Thread(()->{
   String open="",cleanup="",xray="",sing="",stopX="",stopS="",audit="",error="",stage="baseline";
   boolean isolated=false,defaultStable=false,gone=false;android.net.Network observed=null,baseline=null;
   android.net.ConnectivityManager cm=appContext.getSystemService(android.net.ConnectivityManager.class);
   try{
    if(cm==null||vpnPresent(cm)||closed)throw new SecurityException("Disable VPN");
    baseline=cm.getActiveNetwork();if(baseline==null)throw new SecurityException("No physical network");
    android.net.NetworkCapabilities caps=cm.getNetworkCapabilities(baseline);
    if(caps==null||!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)||!(caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)||caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)))throw new SecurityException("Validated uplink required");
    stage="shell_open";open=call(binder,GatewayTunProbeService.ONLINE_OPEN);
    if(!open.startsWith("PACKET_READY | "))throw new IllegalStateException("Online network not ready");
    stage="app_observe";String id=GatewayTunPolicy.field(open,"network"),iface=GatewayTunPolicy.field(open,"interface");
    long end=SystemClock.elapsedRealtime()+2500;do{
     for(android.net.Network n:cm.getAllNetworks()){android.net.LinkProperties lp=cm.getLinkProperties(n);if(n.toString().equals(id)&&lp!=null&&iface!=null&&iface.equals(lp.getInterfaceName())){observed=n;break;}}
     if(observed!=null)break;SystemClock.sleep(50);
    }while(SystemClock.elapsedRealtime()<end);
    final android.net.Network test=observed,uplink=baseline;
    java.util.concurrent.Callable<Void> guard=()->{
     android.net.NetworkCapabilities nc=test==null?null:cm.getNetworkCapabilities(test);
     if(closed||!binder.isBinderAlive()||nc==null||!nc.hasTransport(7)||nc.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)||!uplink.equals(cm.getActiveNetwork())||vpnPresent(cm))throw new SecurityException("Online test isolation changed");
     return null;
    };
    stage="app_isolation";guard.call();isolated=true;
    stage="loan_fd";try(android.os.ParcelFileDescriptor master=coreFd(binder)){
     for(int stageIndex=0;stageIndex<2;stageIndex++){
      guard.call();boolean sb=stageIndex==1;stage=sb?"sing_box_run":"xray_run";String result;
      try(android.os.ParcelFileDescriptor fd=android.os.ParcelFileDescriptor.dup(master.getFileDescriptor())){
       try{
        java.lang.reflect.Method run=Class.forName("pro.igla.vpn.GatewayOnlineCore").getDeclaredMethod("run",Context.class,android.os.ParcelFileDescriptor.class,Profile.class,boolean.class,boolean.class,android.net.Network.class,java.util.concurrent.Callable.class);
        result=(String)run.invoke(null,appContext,fd,onlineProfile,sb,onlineIpv4Only,uplink,(java.util.concurrent.Callable<String>)()->{guard.call();String r=call(binder,onlineIpv4Only?GatewayTunProbeService.ONLINE_IPV4_EXCHANGE:GatewayTunProbeService.ONLINE_EXCHANGE);guard.call();return r;});
       }catch(java.lang.reflect.InvocationTargetException e){throw new IllegalStateException("Core invocation",e.getCause());}
      }
      if(!sb)xray=result;else sing=result;
      if(!result.startsWith("ONLINE_EXCHANGE | "))throw new IllegalStateException("Exchange not complete");
      stage=sb?"sing_box_stop":"xray_stop";guard.call();String stopped=call(binder,GatewayTunProbeService.ONLINE_STOP);
      if(!sb)stopX=stopped;else stopS=stopped;
      if(!stopped.startsWith("ONLINE_STOP | ")||!GatewayTunPolicy.fieldTrue(stopped,"isolatedV4Blocked")||!GatewayTunPolicy.fieldTrue(stopped,"isolatedV6Blocked")||!GatewayTunPolicy.fieldTrue(stopped,"isolatedDnsBlocked"))throw new SecurityException("Stopped-path evidence failed");
     }
    }
    stage="final_observation";guard.call();defaultStable=true;
   }catch(Exception e){Throwable cause=e;for(int i=0;i<5&&cause.getCause()!=null;i++)cause=cause.getCause();error=stage+":"+cause.getClass().getSimpleName();if(stage.equals("shell_open")||stage.equals("loan_fd")||stage.equals("app_isolation")||stage.equals("app_observe")){String message=cause.getMessage();if(message!=null)error+=":"+message.replace("|","/").replace("\n"," ").replace("\r"," ").substring(0,Math.min(180,message.length()));}}
   finally{try{cleanup=call(binder,GatewayTunProbeService.PACKET_CLOSE);}catch(Exception e){cleanup="FAIL_CLEANUP | "+e.getClass().getSimpleName();}}
   if(observed!=null){long end=SystemClock.elapsedRealtime()+2500;do{gone=true;for(android.net.Network n:cm.getAllNetworks())if(observed.equals(n))gone=false;if(gone)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);}
   boolean clean=gone&&GatewayTunPolicy.fieldTrue(cleanup,"teardown")&&GatewayTunPolicy.fieldTrue(cleanup,"closed")&&GatewayTunPolicy.fieldTrue(cleanup,"removed")&&GatewayTunPolicy.fieldTrue(cleanup,"leaseReleased")&&GatewayTunPolicy.fieldTrue(cleanup,"upstreamIdle")&&GatewayTunPolicy.fieldTrue(cleanup,"upstreamCallbackClosed");
   defaultStable=defaultStable&&baseline!=null&&baseline.equals(cm.getActiveNetwork())&&!vpnPresent(cm);
   try{audit=call(binder,GatewayTunProbeService.LIVE_PREFLIGHT);}catch(Exception e){audit="LIVE_BLOCKED | blocker=AUDIT_UNAVAILABLE";}
   boolean localV6="PASS_BIDIRECTIONAL".equals(GatewayTunPolicy.field(open,"localV6Proof"));
   boolean restricted=onlineIpv4Only&&localV6&&GatewayOnlinePolicy.ipv4Restricted(xray,sing,stopX,stopS,isolated,defaultStable,clean,error);
   boolean pass=!onlineIpv4Only&&localV6&&GatewayOnlinePolicy.pass(xray,sing,stopX,stopS,isolated,defaultStable,clean,error);
   boolean partial=!onlineIpv4Only&&GatewayOnlinePolicy.ipv4Only(xray,sing,stopX,stopS,isolated,defaultStable,clean,error);
   final String report=(restricted?"PASS_ISOLATED_IPV4_RESTRICTED":pass?"PASS_ISOLATED_ONLINE":partial?"PARTIAL_ISOLATED_IPV4":"FAIL_ISOLATED_ONLINE")+" | ipv4Only="+onlineIpv4Only+" | localV6Proof="+GatewayTunPolicy.field(open,"localV6Proof")+" | isolated="+isolated+" | defaultStable="+defaultStable+" | cleanup="+clean+" | appNetworkGone="+gone+" | xray="+xray.replace('|','/')+" | singBox="+sing.replace('|','/')+" | xrayStopped="+stopX.replace('|','/')+" | singBoxStopped="+stopS.replace('|','/')+" | openReport="+open.replace('|','/')+" | cleanupReport="+cleanup.replace('|','/')+" | error="+error+" | externalClient=false | tetheringStarted=false | gatewayEnabled=false | productionKillSwitch=false\n"+audit;
   main.post(()->{if(!closed&&phase==GatewayTunPolicy.Phase.UPSTREAM_QA)finish(report);});
  },"igla-gateway-online").start();
 }
 private void runPacket(IBinder binder){
  new Thread(()->{
   String open="",exchange="",cleanup="",error="";
   java.util.concurrent.atomic.AtomicReference<String> liveExchange=new java.util.concurrent.atomic.AtomicReference<>("");
   java.util.concurrent.atomic.AtomicBoolean liveSafe=new java.util.concurrent.atomic.AtomicBoolean(true);
   boolean isolated=false,unchanged=false,appGone=false,opened=false,isolatedBefore=false,isolatedAfter=false;
   android.net.ConnectivityManager cm=appContext.getSystemService(android.net.ConnectivityManager.class);
   android.net.Network baseline=null,observed=null;
   String iface=null,id=null;
   try{
    if(cm==null||android.os.Process.myUid()<10000)throw new SecurityException("Ordinary app observer required");
    baseline=cm.getActiveNetwork();
    if(vpnPresent(cm))throw new IllegalStateException("Disable VPN");
    open=call(binder,GatewayTunProbeService.PACKET_PROBE);
    opened=open.startsWith("PACKET_READY | UID=2000 | ")&&GatewayTunPolicy.fieldTrue(open,"registered");
    iface=GatewayTunPolicy.field(open,"interface");id=GatewayTunPolicy.field(open,"network");
    if(!opened||!GatewayTunPolicy.testInterface(iface)||id==null||!id.matches("[0-9]+"))throw new IllegalStateException("Packet network not ready");
    long end=SystemClock.elapsedRealtime()+2500;
    do{
     for(android.net.Network n:cm.getAllNetworks())if(id.equals(n.toString())){
      android.net.LinkProperties lp=cm.getLinkProperties(n);
      if(lp!=null&&iface.equals(lp.getInterfaceName())){observed=n;break;}
     }
     if(observed!=null)break;SystemClock.sleep(50);
    }while(SystemClock.elapsedRealtime()<end);
    android.net.NetworkCapabilities nc=observed==null?null:cm.getNetworkCapabilities(observed);
    isolated=nc!=null&&nc.hasTransport(7)&&!nc.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET);
    unchanged=java.util.Objects.equals(baseline,cm.getActiveNetwork())&&observed!=null&&!observed.equals(baseline)&&!vpnPresent(cm);
    isolatedBefore=isolated;
    if(!isolated||!unchanged)throw new IllegalStateException("App isolation observation failed");
    if(coreFixture==null)exchange=call(binder,GatewayTunProbeService.PACKET_EXCHANGE);
    else{
     final android.net.Network fixtureNetwork=observed;
     final android.net.Network fixtureBaseline=baseline;
     try(android.os.ParcelFileDescriptor lease=coreFd(binder)){
      exchange=coreFixture.run(appContext,lease,()->{
       android.net.NetworkCapabilities before=cm.getNetworkCapabilities(fixtureNetwork);
       android.util.Log.i("IglaGatewayQA","CORE_NETWORK_LIVE_BEFORE engine="+fixtureEngine+" caps="+before+" active="+cm.getActiveNetwork());
       if(before==null||!before.hasTransport(7)||before.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)||(!java.util.Objects.equals(fixtureBaseline,cm.getActiveNetwork())||vpnPresent(cm))){liveSafe.set(false);throw new IllegalStateException("Core live network not isolated");}
       String reply=call(binder,GatewayTunProbeService.CORE_EXCHANGE);liveExchange.set(reply);
       android.net.NetworkCapabilities after=cm.getNetworkCapabilities(fixtureNetwork);
       android.util.Log.i("IglaGatewayQA","CORE_NETWORK_LIVE_AFTER engine="+fixtureEngine+" caps="+after+" active="+cm.getActiveNetwork());
       if(after==null||!after.hasTransport(7)||after.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)||(!java.util.Objects.equals(fixtureBaseline,cm.getActiveNetwork())||vpnPresent(cm))){liveSafe.set(false);throw new IllegalStateException("Core live network disappeared or changed: "+reply);}
       return reply;
      });
     }
    }
    nc=cm.getNetworkCapabilities(observed);
    isolatedAfter=nc!=null&&nc.hasTransport(7)&&!nc.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET);
    android.util.Log.i("IglaGatewayQA","CORE_NETWORK_POST engine="+fixtureEngine+" caps="+nc+" observed="+observed+" baseline="+baseline+" active="+cm.getActiveNetwork());
    isolated=isolated&&isolatedAfter;
    unchanged=unchanged&&java.util.Objects.equals(baseline,cm.getActiveNetwork())&&!vpnPresent(cm);
   }catch(Exception e){error="app_observer:"+GatewayNetworkProbe.describe(e);if(exchange.isEmpty())exchange=liveExchange.get();}
   finally{
    if(coreFixture!=null)isolated=isolated&&isolatedAfter&&liveSafe.get();
    try{cleanup=call(binder,GatewayTunProbeService.PACKET_CLOSE);}
    catch(Exception e){cleanup="FAIL_CLEANUP | error="+GatewayNetworkProbe.describe(e);}
   }
   if(observed!=null&&cm!=null)try{
    long end=SystemClock.elapsedRealtime()+2500;
    do{boolean listed=false;for(android.net.Network n:cm.getAllNetworks())if(observed.equals(n)){listed=true;break;}appGone=!listed;if(appGone)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);
    unchanged=unchanged&&java.util.Objects.equals(baseline,cm.getActiveNetwork())&&!vpnPresent(cm);
   }catch(Exception e){unchanged=false;error+=";app_cleanup:"+GatewayNetworkProbe.describe(e);}
   boolean clean=opened&&appGone&&GatewayTunPolicy.fieldTrue(cleanup,"teardown")&&GatewayTunPolicy.fieldTrue(cleanup,"closed")&&GatewayTunPolicy.fieldTrue(cleanup,"removed");
   boolean upstreamObserved=GatewayTunPolicy.fieldTrue(cleanup,"upstreamObserved"),upstreamIdle=GatewayTunPolicy.fieldTrue(cleanup,"upstreamIdle"),upstreamCallbackClosed=GatewayTunPolicy.fieldTrue(cleanup,"upstreamCallbackClosed");
   if(coreFixture!=null)clean=clean&&upstreamObserved&&upstreamIdle&&upstreamCallbackClosed;
   boolean exchangeOk=exchange.startsWith("PACKET_EXCHANGE_OK | ");
   String tx=packetCount(exchange,"txPackets"),rx=packetCount(exchange,"rxPackets");
   String verdict=GatewayPacketProof.verdict(exchangeOk&&"1".equals(tx),exchangeOk&&"1".equals(rx),isolated,unchanged,clean);
   if(!opened)verdict="FAIL_PACKET_OPEN";
   if(coreFixture!=null&&verdict.equals("PASS_ISOLATED_UDP"))verdict="PASS_CORE_ISOLATED_UDP";
   if(!error.isEmpty()&&verdict.startsWith("PASS"))verdict="FAIL_OBSERVATION";
   String result=verdict+" | txPackets="+tx+" | rxPackets="+rx+" | txBytes="+packetCount(exchange,"txBytes")+" | rxBytes="+packetCount(exchange,"rxBytes")
    +" | isolated="+isolated+" | defaultUnchanged="+unchanged+" | cleanup="+clean
    +" | observer=app | observerUid="+android.os.Process.myUid()+" | appNetworkGone="+appGone+" | upstreamSelected=false | vpnForwarding=false | externalClient=false | coreFixture="+(coreFixture!=null)+" | engine="+fixtureEngine
    +" | upstreamObserved="+upstreamObserved+" | upstreamIdle="+upstreamIdle+" | upstreamCallbackClosed="+upstreamCallbackClosed
    +" | isolatedBefore="+isolatedBefore+" | isolatedAfter="+isolatedAfter+" | openReport="+open.replace('|','/')+" | exchangeReport="+exchange.replace('|','/')+" | cleanupReport="+cleanup.replace('|','/')+(error.isEmpty()?"":" | error="+error);
   main.post(()->{if(!closed&&phase==GatewayTunPolicy.Phase.UPSTREAM_QA)finish(result);});
  },"igla-gateway-packet-observer").start();
 }
 private void runOfflineXray(IBinder binder){
  new Thread(()->{
   java.util.concurrent.FutureTask<String> shell=new java.util.concurrent.FutureTask<>(()->call(binder,offlineComplex?GatewayTunProbeService.OFFLINE_COMPLEX:GatewayTunProbeService.OFFLINE_XRAY));
   new Thread(shell,"igla-offline-xray-shell").start();
   String core="FAIL_CORE_NOT_STARTED",report="FAIL_OFFLINE_XRAY_NO_REPORT";boolean ok=false;
   try(android.os.ParcelFileDescriptor fd=coreFd(binder,GatewayTunProbeService.OFFLINE_XRAY_FD)){
    if(appContext.getSystemService(android.net.ConnectivityManager.class).getActiveNetwork()!=null)throw new SecurityException("Default network present");
    core=offlineComplex?GatewayCoreQaPolicy.offlineComplex(appContext,fd,()->!shell.isDone()):GatewayCoreQaPolicy.offlineXray(appContext,fd);
    ok=offlineComplex?core.startsWith("CORE_COMPLEX_OK | "):core.startsWith("CORE_ECHO_ACK_OK | ")&&GatewayTunPolicy.fieldTrue(core,"echoConfirmed");
   }catch(Exception e){Throwable cause=e instanceof java.lang.reflect.InvocationTargetException&&e.getCause()!=null?e.getCause():e;core="FAIL_CORE_"+cause.getClass().getSimpleName();}
   finally{try{if(!"CORE_RESULT_ACK".equals(call(binder,ok?GatewayTunProbeService.OFFLINE_XRAY_OK:GatewayTunProbeService.OFFLINE_XRAY_FAIL)))ok=false;}catch(Exception e){ok=false;}}
   try{report=shell.get(offlineComplex?330:110,java.util.concurrent.TimeUnit.SECONDS);}catch(Exception e){report="FAIL_OFFLINE_XRAY_REPORT | error="+e.getClass().getSimpleName();}
   if(!ok&&report.startsWith("PASS"))report=report.replaceFirst("PASS_OFFLINE_","FAIL_OFFLINE_");
   String live="";
   if(offlineComplex&&GatewayTunPolicy.fieldTrue(report,"cleanupComplete")&&GatewayTunPolicy.fieldTrue(report,"offlineFinal")){
    try{live="\n"+call(binder,GatewayTunProbeService.LIVE_PREFLIGHT);}catch(Exception e){live="\nLIVE_BLOCKED | blocker=AUDIT_UNAVAILABLE | gatewayEnabled=false";}
   }
   final String result=report+" | appCoreResult="+core+" | clientAck="+ok+live;
   main.post(()->{if(!closed&&phase==GatewayTunPolicy.Phase.UPSTREAM_QA)finish(result);});
  },"igla-offline-xray-app").start();
 }
 private static android.os.ParcelFileDescriptor coreFd(IBinder binder)throws Exception{return coreFd(binder,GatewayTunProbeService.CORE_FD);}
 private static android.os.ParcelFileDescriptor coreFd(IBinder binder,int code)throws Exception{
  Parcel in=Parcel.obtain(),out=Parcel.obtain();
  try{in.writeInterfaceToken(GatewayTunProbeService.DESCRIPTOR);if(!binder.transact(code,in,out,0))throw new IllegalStateException("Core FD transaction");out.readException();return android.os.ParcelFileDescriptor.CREATOR.createFromParcel(out);}
  finally{out.recycle();in.recycle();}
 }
 private static String packetCount(String report,String key){
  String v=GatewayTunPolicy.field(report,key);return v!=null&&v.matches("[0-9]+")?v:"0";
 }
 private void runNetwork(IBinder binder){
  new Thread(()->{
   String open="",cleanup="",error="",appGone="unknown";
   boolean registered=false,caps=false,isolated=false,defaultObserved=false,defaultSafe=false;
   String iface=null,id=null;
   android.net.ConnectivityManager cm=appContext.getSystemService(android.net.ConnectivityManager.class);
   android.net.Network observed=null;
   try{
    if(cm==null||android.os.Process.myUid()<10000)throw new SecurityException("Ordinary app observer required");
    android.net.Network baseline=cm.getActiveNetwork();
    open=call(binder,GatewayTunProbeService.NETWORK);
    registered=open.startsWith("READY | UID=2000 | ")&&GatewayTunPolicy.fieldTrue(open,"fd")&&GatewayTunPolicy.fieldTrue(open,"present")&&GatewayTunPolicy.fieldTrue(open,"registered");
    iface=GatewayTunPolicy.field(open,"interface");id=GatewayTunPolicy.field(open,"network");
    if(registered&&GatewayTunPolicy.testInterface(iface)&&id!=null&&id.matches("[0-9]+")){
     android.net.Network active=cm.getActiveNetwork();
     defaultObserved=true;defaultSafe=java.util.Objects.equals(baseline,active)&&(active==null||!id.equals(active.toString()));
     long end=SystemClock.elapsedRealtime()+2500;
     do{
      for(android.net.Network n:cm.getAllNetworks())if(id.equals(n.toString())){
       android.net.LinkProperties lp=cm.getLinkProperties(n);
       if(lp!=null&&iface.equals(lp.getInterfaceName())){observed=n;break;}
      }
      if(observed!=null)break;SystemClock.sleep(50);
     }while(SystemClock.elapsedRealtime()<end);
     if(observed!=null){
      android.net.NetworkCapabilities nc=cm.getNetworkCapabilities(observed);
      caps=nc!=null;
      // TRANSPORT_TEST=7 in AOSP API 35; public hasTransport(int), no hidden reflection.
      isolated=caps&&nc.hasTransport(7)&&!nc.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET);
     }else error="app_visibility:network_not_listed";
    }
   }catch(Exception e){error="observe:"+GatewayNetworkProbe.describe(e);}
   finally{
    try{cleanup=call(binder,GatewayTunProbeService.NETWORK_CLOSE);}
    catch(Exception e){cleanup="FAIL_CLEANUP | error="+GatewayNetworkProbe.describe(e);}
   }
   if(observed!=null&&cm!=null)try{
    long end=SystemClock.elapsedRealtime()+2500;boolean gone=false;
    do{boolean listed=false;for(android.net.Network n:cm.getAllNetworks())if(observed.equals(n)){listed=true;break;}
     gone=!listed;if(gone)break;SystemClock.sleep(50);
    }while(SystemClock.elapsedRealtime()<end);
    appGone=Boolean.toString(gone);
   }catch(Exception e){error+=";app_cleanup:"+GatewayNetworkProbe.describe(e);}
   boolean teardown=GatewayTunPolicy.fieldTrue(cleanup,"teardown"),gone=GatewayTunPolicy.fieldTrue(cleanup,"networkGone");
   boolean closedFd=GatewayTunPolicy.fieldTrue(cleanup,"closed"),removed=GatewayTunPolicy.fieldTrue(cleanup,"removed");
   String verdict=GatewayTunPolicy.observedNetworkVerdict(GatewayTunPolicy.fieldTrue(open,"fd"),GatewayTunPolicy.fieldTrue(open,"present"),registered,caps,isolated,defaultObserved,defaultSafe,teardown,gone&&"true".equals(appGone),closedFd,removed);
   String result=verdict+" | observer=app | observerUid="+android.os.Process.myUid()+" | capabilitiesObserved="+caps
    +" | isolated="+(caps?Boolean.toString(isolated):"unknown")+" | defaultObserved="+defaultObserved
    +" | defaultUnchanged="+(defaultObserved?Boolean.toString(defaultSafe):"unknown")+" | appNetworkGone="+appGone
    +" | "+open+" | "+cleanup+(error.isEmpty()?"":" | error="+error);
   main.post(()->{if(!closed&&phase==GatewayTunPolicy.Phase.NETWORK)finish(result);});
  },"igla-gateway-network-observer").start();
 }
 private void finish(String report){
  if(closed)return;
  String summary=report+" | phase="+phase.name()+" | elapsed="+elapsed()+" ms";
  close();done.accept(summary);
 }
 @Override public void close(){
  if(closed)return;
  closed=true;main.removeCallbacks(timeout);
  try{Shizuku.unbindUserService(args,connection,true);}catch(RuntimeException ignored){}
 }
}
