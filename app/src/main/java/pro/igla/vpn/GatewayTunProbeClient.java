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
 private final boolean network;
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
     advance(network?GatewayTunPolicy.Phase.NETWORK:GatewayTunPolicy.Phase.TUN);
     runCall(binder,network?GatewayTunProbeService.NETWORK:GatewayTunProbeService.PROBE,GatewayTunProbeClient.this::finish);
    });
   });
  }
  @Override public void onServiceDisconnected(ComponentName n){main.post(()->finish("FAIL_DISCONNECTED_"+phase.name()));}
 };
 GatewayTunProbeClient(Context context,Consumer<String> progress,Consumer<String> done){
  this(context,false,progress,done);
 }
 GatewayTunProbeClient(Context context,boolean network,Consumer<String> progress,Consumer<String> done){
  this.network=network;this.progress=progress;this.done=done;
  args=new Shizuku.UserServiceArgs(new ComponentName(context,GatewayTunProbeService.class))
   .processNameSuffix("gateway_probe").daemon(false).version(3);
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
