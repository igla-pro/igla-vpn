package pro.igla.vpn;

import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Handler;
import android.os.Looper;
import rikka.shizuku.Shizuku;
import java.util.function.Consumer;

/** Bounded single-use connection, with no transferable descriptors or command input. */
final class GatewayTunProbeClient implements AutoCloseable {
 private final Handler main=new Handler(Looper.getMainLooper());
 private final Shizuku.UserServiceArgs args;
 private final Consumer<String> done;
 private boolean closed;
 private final Runnable timeout=()->finish("FAIL_TIMEOUT | завершение сервиса запрошено");
 private final ServiceConnection connection=new ServiceConnection(){
  @Override public void onServiceConnected(ComponentName n,IBinder binder){
   if(closed)return;
   Thread worker=new Thread(()->{
    String report;
    Parcel in=Parcel.obtain(),out=Parcel.obtain();
    try{
     in.writeInterfaceToken(GatewayTunProbeService.DESCRIPTOR);
     if(!binder.transact(GatewayTunProbeService.PROBE,in,out,0))throw new IllegalStateException("Unknown transaction");
     out.readException();report=out.readString();
     if(report==null)report="FAIL_EMPTY";
    }catch(Exception e){report="FAIL_BINDER | "+e.getClass().getSimpleName();}
    finally{out.recycle();in.recycle();}
    final String result=report;main.post(()->finish(result));
   },"igla-gateway-probe");
   worker.start();
  }
  @Override public void onServiceDisconnected(ComponentName n){finish("FAIL_DISCONNECTED");}
 };
 GatewayTunProbeClient(Context context,Consumer<String> done){
  this.done=done;
  args=new Shizuku.UserServiceArgs(new ComponentName(context,GatewayTunProbeService.class))
   .processNameSuffix("gateway_probe").daemon(false).version(1);
 }
 void start(){
  main.postDelayed(timeout,15000);
  try{Shizuku.bindUserService(args,connection);}catch(RuntimeException e){finish("FAIL_START | "+e.getClass().getSimpleName());}
 }
 private void finish(String report){if(closed)return;close();done.accept(report);}
 @Override public void close(){
  if(closed)return;
  closed=true;main.removeCallbacks(timeout);
  try{Shizuku.unbindUserService(args,connection,true);}catch(RuntimeException ignored){}
 }
}
