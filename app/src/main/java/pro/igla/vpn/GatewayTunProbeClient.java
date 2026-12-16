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
 private boolean closed,connected;
 private final boolean network,upstreamCaps,upstreamExperiment,packetProbe;
 private final Context appContext;
 private GatewayTunPolicy.Phase phase=GatewayTunPolicy.Phase.BIND;
 private long started;
 private final Runnable timeout=()->finish(GatewayTunPolicy.timeout(phase)+" | завершение сервиса запрошено");
 private final ServiceConnection connection=new ServiceConnection(){
  @Override public void onServiceConnected(ComponentName n,IBinder binder){
   main.post(()->{
    if(closed||connected)return;
    connected=true;advance(GatewayTunPolicy.Phase.HANDSHAKE);
    runCall(binder,GatewayTunProbeService.HANDSHAKE,report->{
     if(!"HANDSHAKE_OK | UID=2000".equals(report)){finish(report);return;}
     advance((upstreamExperiment||packetProbe)?GatewayTunPolicy.Phase.UPSTREAM_QA:network?GatewayTunPolicy.Phase.NETWORK:GatewayTunPolicy.Phase.TUN);
     if(packetProbe)runCall(binder,GatewayTunProbeService.PACKET_PROBE,GatewayTunProbeClient.this::finish);else if(upstreamExperiment)runCall(binder,GatewayTunProbeService.UPSTREAM_EXPERIMENT,GatewayTunProbeClient.this::finish);else if(upstreamCaps)runCall(binder,GatewayTunProbeService.UPSTREAM_CAPS,GatewayTunProbeClient.this::finish);else if(network)runNetwork(binder);else runCall(binder,GatewayTunProbeService.PROBE,GatewayTunProbeClient.this::finish);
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
   .processNameSuffix(network?"gateway_network":"gateway_tun").daemon(false).version(8);
 }
 private void advance(GatewayTunPolicy.Phase next){
  phase=next;main.removeCallbacks(timeout);
  main.postDelayed(timeout,GatewayTunPolicy.timeoutMs(next));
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
 private static String call(IBinder binder,int code)throws Exception{
  Parcel in=Parcel.obtain(),out=Parcel.obtain();
  try{in.writeInterfaceToken(GatewayTunProbeService.DESCRIPTOR);
   if(!binder.transact(code,in,out,0))throw new IllegalStateException("Unknown transaction");
   out.readException();String report=out.readString();
   if(report==null)throw new IllegalStateException("Empty response");return report;
  }finally{out.recycle();in.recycle();}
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
