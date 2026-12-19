package pro.igla.vpn;
import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import java.util.concurrent.atomic.*;
import java.util.function.*;
public final class GatewayPhoneVpnService extends VpnService {
 static final String WAIT="pro.igla.vpn.gateway.phone.WAIT",CONTROL="pro.igla.vpn.gateway.phone.CONTROL";
 static final int PING=1,RUN=2,END=3,STATUS=4;
 private static final String CHANNEL="gateway_phone";private static final int NOTIFICATION=9919;
 private static final class Request {final Profile profile;final boolean sing;final int gen;Request(Profile p,boolean s,int g){profile=p;sing=s;gen=g;}}
 private final Handler main=new Handler(Looper.getMainLooper());private final AtomicReference<Request> wanted=new AtomicReference<>();
 private final AtomicBoolean stopped=new AtomicBoolean();private volatile ParcelFileDescriptor master;private volatile long lastPing;
 private Messenger parent;private IBinder parentBinder;private Thread worker;private boolean foreground;
 private final IBinder.DeathRecipient parentDead=()->main.post(this::end);
 private final Messenger inbox=new Messenger(new Handler(Looper.getMainLooper(),this::receive));
 private final Runnable watchdog=new Runnable(){public void run(){if(stopped.get())return;if(!GatewayCombinedPolicy.fresh(lastPing,SystemClock.elapsedRealtime())){publish("PHONE_FAILED | reason=HEARTBEAT_LOST");end();return;}main.postDelayed(this,1000);}};
 @Override public IBinder onBind(Intent i){return i!=null&&CONTROL.equals(i.getAction())?inbox.getBinder():super.onBind(i);}
 @Override public int onStartCommand(Intent i,int f,int id){
  if(i==null||!WAIT.equals(i.getAction())||!GatewayOfflinePolicy.enabled()){stopSelf();return START_NOT_STICKY;}
  if(!foreground){NotificationManager nm=getSystemService(NotificationManager.class);nm.createNotificationChannel(new NotificationChannel(CHANNEL,"VPN телефона и Gateway",NotificationManager.IMPORTANCE_LOW));startForeground(NOTIFICATION,new Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle(getString(R.string.app_name)+" · телефон").setContentText("Совместный режим Gateway; возможны утечки при сбое").setOngoing(true).build());foreground=true;lastPing=SystemClock.elapsedRealtime();main.post(watchdog);}
  return START_NOT_STICKY;
 }
 private boolean receive(Message m){
  if(m.sendingUid!=android.os.Process.myUid()||m.replyTo==null||stopped.get())return true;
  IBinder b=m.replyTo.getBinder();if(parentBinder==null){parentBinder=b;parent=m.replyTo;try{b.linkToDeath(parentDead,0);}catch(RemoteException e){end();return true;}}
  if(!parentBinder.equals(b))return true;lastPing=SystemClock.elapsedRealtime();
  if(m.what==END){end();return true;}
  if(m.what==RUN){try{
    Request old=wanted.get();if(m.arg1<=0||old!=null&&m.arg1<=old.gen)return true;
    if(VpnService.prepare(this)!=null)throw new SecurityException("PHONE_VPN_CONSENT_REQUIRED");
    Profile p=Profile.parse(m.getData().getString("profile",""));if(p==null)throw new IllegalArgumentException("PROFILE");
    boolean sing=m.getData().getBoolean("sing");GatewayOnlineConfig.createPhone(p,sing);wanted.set(new Request(p,sing,m.arg1));
    if(worker==null){worker=new Thread(this::run,"igla-phone-core");worker.start();}
   }catch(Exception e){publish("PHONE_FAILED | reason="+GatewayExternalPolicy.safeFailure(e));end();}}
  return true;
 }
 private void run(){
  try{
   ConnectivityManager cm=getSystemService(ConnectivityManager.class);Network uplink=cm.getActiveNetwork();NetworkCapabilities caps=uplink==null?null:cm.getNetworkCapabilities(uplink);
   if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))throw new SecurityException("PHONE_PHYSICAL_REQUIRED");
   Builder b=new Builder().setSession(getString(R.string.app_name)+" · телефон + Gateway").setMtu(1500).addAddress(GatewayCombinedPolicy.PHONE4,30).addAddress(GatewayCombinedPolicy.PHONE6,126).addRoute("0.0.0.0",0).addRoute("::",0).addDnsServer("1.1.1.1").setUnderlyingNetworks(new Network[]{uplink});
   b.addDisallowedApplication(getPackageName());b.addDisallowedApplication("com.android.shell");if(stopped.get())return;
   ParcelFileDescriptor tun=b.establish();if(tun==null)throw new SecurityException("PHONE_TUN_FAILED");master=tun;if(stopped.get())return;
   int completed=0;while(!stopped.get()){
    Request r=wanted.get();if(r==null||r.gen<=completed){SystemClock.sleep(100);continue;}
    publish("PHONE_STARTING | generation="+r.gen+" | engine="+(r.sing?"sing-box":"Xray"));
    try(ParcelFileDescriptor loan=ParcelFileDescriptor.dup(tun.getFileDescriptor())){
     java.lang.reflect.Method method=Class.forName("pro.igla.vpn.GatewayPhoneCore").getDeclaredMethod("run",GatewayPhoneVpnService.class,ParcelFileDescriptor.class,Profile.class,boolean.class,Network.class,BooleanSupplier.class,Runnable.class);
     method.invoke(null,this,loan,r.profile,r.sing,uplink,(BooleanSupplier)()->stopped.get()||wanted.get()!=r,(Runnable)()->publish("PHONE_CORE_RUNNING | generation="+r.gen+" | engine="+(r.sing?"sing-box":"Xray")+" | phoneEgressVerified=false"));
    }completed=r.gen;
   }
  }catch(Exception e){if(!stopped.get()){Throwable t=e instanceof java.lang.reflect.InvocationTargetException&&e.getCause()!=null?e.getCause():e;publish("PHONE_FAILED | reason="+GatewayExternalPolicy.safeFailure(t));}}
  finally{closeTun();main.post(this::end);}
 }
 private void publish(String text){main.post(()->{if(parent!=null)try{Message m=Message.obtain(null,STATUS);Bundle b=new Bundle();b.putString("status",text);m.setData(b);parent.send(m);}catch(RemoteException e){end();}});}
 private synchronized void closeTun(){ParcelFileDescriptor t=master;master=null;if(t!=null)try{t.close();}catch(Exception ignored){}}
 private void end(){if(stopped.compareAndSet(false,true)){main.removeCallbacks(watchdog);closeTun();if(foreground){stopForeground(STOP_FOREGROUND_REMOVE);foreground=false;}stopSelf();}}
 @Override public void onRevoke(){publish("PHONE_FAILED | reason=VPN_REVOKED");end();super.onRevoke();}
 @Override public void onDestroy(){stopped.set(true);main.removeCallbacks(watchdog);closeTun();if(parentBinder!=null)parentBinder.unlinkToDeath(parentDead,0);if(foreground)stopForeground(STOP_FOREGROUND_REMOVE);super.onDestroy();}
}
