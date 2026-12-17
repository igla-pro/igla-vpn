package pro.igla.vpn;
import android.content.*;
import android.os.*;
import java.util.function.Consumer;
final class GatewayPhoneLink implements AutoCloseable {
 private final Context context;private final Consumer<String> report;private final Handler main=new Handler(Looper.getMainLooper());
 private boolean bound,closed;private Messenger remote;private GatewaySharingController.Choice pending;private int generation,sent;
 private final Messenger local;
 private final Runnable heartbeat=new Runnable(){public void run(){if(closed)return;if(remote!=null){send(GatewayPhoneVpnService.PING,null,0);flush();}main.postDelayed(this,2000);}};
 private final ServiceConnection connection=new ServiceConnection(){
  public void onServiceConnected(ComponentName n,IBinder b){if(closed)return;remote=new Messenger(b);send(GatewayPhoneVpnService.PING,null,0);flush();}
  public void onServiceDisconnected(ComponentName n){remote=null;if(!closed)report.accept("PHONE_FAILED | reason=PROCESS_DISCONNECTED");}
  public void onBindingDied(ComponentName n){onServiceDisconnected(n);}
  public void onNullBinding(ComponentName n){onServiceDisconnected(n);}
 };
 GatewayPhoneLink(Context c,Consumer<String> r){context=c;report=r;local=new Messenger(new Handler(Looper.getMainLooper(),m->{if(!closed&&m.sendingUid==android.os.Process.myUid()&&m.what==GatewayPhoneVpnService.STATUS)report.accept(m.getData().getString("status","PHONE_UNKNOWN"));return true;}));}
 void start(){
  context.startForegroundService(new Intent(context,GatewayPhoneVpnService.class).setAction(GatewayPhoneVpnService.WAIT));
  bound=context.bindService(new Intent(context,GatewayPhoneVpnService.class).setAction(GatewayPhoneVpnService.CONTROL),connection,Context.BIND_AUTO_CREATE);
  if(!bound)throw new IllegalStateException("PHONE_BIND_FAILED");
  main.post(heartbeat);
 }
 void update(GatewaySharingController.Choice c,int g){if(!closed&&g>generation){pending=c;generation=g;flush();}}
 private void flush(){if(remote!=null&&pending!=null&&generation>sent){Bundle b=new Bundle();b.putString("profile",pending.profile.raw);b.putBoolean("sing",pending.sing);if(send(GatewayPhoneVpnService.RUN,b,generation))sent=generation;}}
 private boolean send(int command,Bundle b,int g){
  if(remote==null)return false;try{Message m=Message.obtain(null,command,g,0);m.replyTo=local;if(b!=null)m.setData(b);remote.send(m);return true;}
  catch(RemoteException e){remote=null;if(!closed)report.accept("PHONE_FAILED | reason=IPC");return false;}
 }
 @Override public void close(){if(closed)return;closed=true;main.removeCallbacks(heartbeat);send(GatewayPhoneVpnService.END,null,0);if(bound){try{context.unbindService(connection);}catch(RuntimeException ignored){}bound=false;}try{context.stopService(new Intent(context,GatewayPhoneVpnService.class));}catch(RuntimeException ignored){}remote=null;pending=null;}
}
