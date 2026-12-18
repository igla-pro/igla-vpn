package pro.igla.vpn;
import android.app.*;
import android.content.*;
import android.os.*;
import android.content.pm.PackageManager;
import rikka.shizuku.Shizuku;
/** User-started FGS; never silently restarts a VPN or hotspot following process death. */
public final class GatewaySharingService extends Service {
 static final String START="pro.igla.vpn.gateway.START",STOP="pro.igla.vpn.gateway.STOP",SWITCH="pro.igla.vpn.gateway.SWITCH",RECOVER="pro.igla.vpn.gateway.RECOVER";
 static final String CHANNEL="gateway_sharing";static final int NOTIFICATION=9917;
 static volatile boolean busy,ready,recovering,combinedActive,attachedActive;private boolean disconnectAfter;static volatile String phoneStatus="PHONE_OFF";private GatewayPhoneLink phone;
 static volatile String status="Раздача выключена";static volatile int protectionMode=GatewayProtectionPolicy.OFF;
 private GatewayTunProbeClient client;private GatewaySharingController controller;
 private android.os.PowerManager.WakeLock wake;private boolean foreground;private String failureBeforeRecovery="";
 static SharedPreferences options(Context c){return c.getSharedPreferences("gateway_sharing_options",MODE_PRIVATE);}
 static SharedPreferences prefs(Context c){return c.getSharedPreferences("gateway_offline_recovery",MODE_PRIVATE);}
 static int pendingType(Context c){SharedPreferences p=prefs(c);return p.getBoolean("pending",false)?p.getInt("sharingType",-1):-1;}
 static boolean allowed(Context c){
  if(!GatewayOfflinePolicy.enabled())return false;
  try{return Shizuku.pingBinder()&&Shizuku.getVersion()>=13&&Shizuku.getUid()==2000&&Shizuku.checkSelfPermission()==PackageManager.PERMISSION_GRANTED
   &&Shizuku.checkRemotePermission("android.permission.MANAGE_TEST_NETWORKS")==PackageManager.PERMISSION_GRANTED
   &&Shizuku.checkRemotePermission("android.permission.TETHER_PRIVILEGED")==PackageManager.PERMISSION_GRANTED
   &&Shizuku.checkRemotePermission("android.permission.NETWORK_SETTINGS")==PackageManager.PERMISSION_GRANTED;}catch(RuntimeException e){return false;}
 }
 static boolean blocksVpn(Context c){return busy||GatewaySharingPolicy.validType(pendingType(c));}
 static void maybeRecover(Activity a){
  if(!busy&&GatewaySharingPolicy.validType(pendingType(a))&&allowed(a))try{a.startForegroundService(new Intent(a,GatewaySharingService.class).setAction(RECOVER));}catch(RuntimeException e){status="FAIL_SHARING_RECOVERY_START";}
 }
 @Override public IBinder onBind(Intent i){return null;}
 @Override public int onStartCommand(Intent i,int flags,int id){
  String action=i==null?null:i.getAction();
  if(STOP.equals(action)){
   if(attachedActive&&i.getBooleanExtra("disconnectVpn",false))disconnectAfter=true;
   if(controller!=null){boolean wasReady=ready;stopPhone();controller.stop();ready=false;status="Остановка · трафик может идти напрямую";if(!wasReady&&client!=null)client.cancelExternal();updateNotification();}
   else if(!busy)stopSelf();return START_NOT_STICKY;
  }
  if(SWITCH.equals(action)){
   if(controller!=null&&ready){Profile p=profile(i);if(p!=null&&controller.change(p,i.getBooleanExtra("sing",false))){ready=false;status="SHARING_SWITCHING | protection="+GatewayProtectionPolicy.name(protectionMode);updateNotification();}}
   return START_NOT_STICKY;
  }
  if(busy)return START_NOT_STICKY;
  if(!START.equals(action)&&!RECOVER.equals(action)){stopSelf();return START_NOT_STICKY;}
  busy=true;ready=false;recovering=RECOVER.equals(action);if(!recovering){GatewayDiagnostics.reset();GatewayDiagnostics.note("attach status="+GatewayAttachedSession.lastCaptureStatus);}
  try{
   startForeground(NOTIFICATION,notification());foreground=true;
   if(!allowed(this))throw new SecurityException("SHIZUKU_REQUIRED");
   IglaApp app=(IglaApp)getApplication();
   boolean attach=START.equals(action)&&i.getBooleanExtra("attached",false);
   GatewayAttachedSession session=attach?app.attachedSession:null;
   if(attach&&(session==null||!session.valid(this)||app.shareGateway!=null&&app.shareGateway.running()))throw new IllegalStateException("ACTIVE_VPN_ATTACH_UNAVAILABLE");
   if(!attach&&!recovering&&(app.state!=IglaApp.State.IDLE||app.checking||app.importing||app.speedChecking))throw new IllegalStateException("APP_BUSY");
   if(recovering){
    int t=pendingType(this);if(!GatewaySharingPolicy.validType(t)){finish("FAIL_SHARING_RECOVERY | error=NO_MARKER");return START_NOT_STICKY;}
    status="Восстановление сетевых настроек";updateNotification();
    client=new GatewayTunProbeClient(this,false,true,this::progress,this::finish);client.setSharingRecovery(t);client.start();return START_NOT_STICKY;
   }
   int type=i.getIntExtra("type",-1),mode=i.getIntExtra("protection",GatewayProtectionPolicy.OFF);Profile p=attach?session.profile:profile(i);
   if(!i.getBooleanExtra("consent",false)||!GatewaySharingPolicy.validType(type)||!GatewayProtectionPolicy.valid(mode)||p==null)throw new SecurityException("CONSENT_OR_PROFILE_REQUIRED");
   if(prefs(this).getBoolean("pending",false)||GatewayDirectTunProbe.busy())throw new IllegalStateException("RECOVERY_OR_LAB_BUSY");
   if(!prefs(this).edit().putBoolean("pending",true).putInt("sharingType",type).commit())throw new IllegalStateException("RECOVERY_MARKER_FAILED");
   android.os.PowerManager pm=getSystemService(android.os.PowerManager.class);wake=pm.newWakeLock(android.os.PowerManager.PARTIAL_WAKE_LOCK,"igla:gateway-sharing");wake.setReferenceCounted(false);wake.acquire();
   protectionMode=mode;attachedActive=attach;combinedActive=!attach&&i.getBooleanExtra("combined",false);controller=new GatewaySharingController(p,attach?"sing-box".equalsIgnoreCase(session.engine):i.getBooleanExtra("sing",false),type,mode,combinedActive,session);
   if(combinedActive){if(android.net.VpnService.prepare(this)!=null)throw new SecurityException("PHONE_VPN_CONSENT_REQUIRED");phoneStatus="PHONE_WAITING_GATEWAY";phone=new GatewayPhoneLink(this,this::phoneReport);phone.start();}else phoneStatus=attach?"PHONE_EXISTING_VPN | engine="+session.engine:"PHONE_OFF";
   status="Подготовка Gateway · "+GatewayProtectionPolicy.name(mode);updateNotification();
   client=new GatewayTunProbeClient(this,false,true,this::progress,this::finish);client.setSharing(controller);client.start();app.refresh();
  }catch(Exception e){GatewayDiagnostics.failure("sharing start",e);finish("FAIL_SHARING_START | error="+GatewayExternalPolicy.safeFailure(e));}
  return START_NOT_STICKY;
 }
 private Profile profile(Intent i){
  IglaApp app=(IglaApp)getApplication();int index=i.getIntExtra("profile",-1);if(index<0||index>=app.profiles.size())return null;
  Profile p=app.profiles.get(index);try{GatewayOnlineConfig.createManual(p,i.getBooleanExtra("sing",false));return p;}catch(Exception e){return null;}
 }
 private void progress(String r){
  if(controller!=null&&controller.stopped())return;
  boolean old=ready;String previous=status.split(" \\| ",2)[0];status=r;ready=r.startsWith("SHARING_READY")||r.startsWith("SHARING_UNVERIFIED");if(phone!=null&&controller!=null&&ready)phone.update(controller.current,controller.generation);if(old!=ready||!previous.equals(r.split(" \\| ",2)[0]))updateNotification();((IglaApp)getApplication()).refresh();
 }
 private void phoneReport(String report){GatewayDiagnostics.note(report);phoneStatus=report;if(report.startsWith("PHONE_FAILED")&&controller!=null){controller.stop();ready=false;if(client!=null)client.cancelExternal();stopPhone();}updateNotification();}
 private void stopPhone(){if(phone!=null){phone.close();phone=null;}}
 private Notification notification(){
  NotificationManager nm=getSystemService(NotificationManager.class);nm.createNotificationChannel(new NotificationChannel(CHANNEL,"Прозрачная VPN-раздача",NotificationManager.IMPORTANCE_LOW));
  PendingIntent open=PendingIntent.getActivity(this,1,new Intent(this,GatewaySharingActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
  PendingIntent stop=PendingIntent.getService(this,2,new Intent(this,GatewaySharingService.class).setAction(STOP),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
  return new Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle("igLA Gateway · "+(GatewayProtectionPolicy.protectedMode(protectionMode)?"эксп. защита":"без защиты"))
   .setContentText(recovering?"Восстановление сети":ready?"Раздача активна · возможен обход VPN":status.startsWith("SHARING_RECOVERING")?"Восстановление VPN":status.startsWith("SHARING_HEALTH_WARNING")?"Ошибка проверки VPN":"Подготовка или остановка").setContentIntent(open).setOngoing(true).addAction(new Notification.Action.Builder(null,"Остановить",stop).build()).build();
 }
 private void updateNotification(){if(foreground)getSystemService(NotificationManager.class).notify(NOTIFICATION,notification());}
 private void finish(String report){
  GatewayDiagnostics.note(report);
  stopPhone();combinedActive=false;
  boolean clean=GatewaySharingPolicy.cleanupConfirmed(report);
  int type=pendingType(this);
  if(!clean&&!recovering&&controller!=null&&GatewaySharingPolicy.validType(type)&&allowed(this)){
   failureBeforeRecovery=report;controller=null;client=null;ready=false;recovering=true;status="Автовосстановление после сбоя";updateNotification();
   try{client=new GatewayTunProbeClient(this,false,true,this::progress,this::finish);client.setSharingRecovery(type);client.start();return;}
   catch(Exception e){report+=" | recoveryStart="+GatewayExternalPolicy.safeFailure(e);}
  }
  if(clean){
   if(!prefs(this).edit().putBoolean("pending",false).remove("sharingType").commit())report+=" | RECOVERY_MARKER_NOT_CLEARED";
  }
  attachedActive=false;
  boolean disconnect=disconnectAfter&&clean;disconnectAfter=false;
  status=(failureBeforeRecovery.isEmpty()?"":failureBeforeRecovery+"\n")+report;failureBeforeRecovery="";ready=false;busy=false;recovering=false;controller=null;client=null;
  ((IglaApp)getApplication()).refresh();
  if(wake!=null&&wake.isHeld())wake.release();wake=null;
  if(foreground){stopForeground(STOP_FOREGROUND_REMOVE);foreground=false;}stopSelf();
  if(disconnect)try{startService(new Intent(this,TunnelService.class).setAction(TunnelService.DISCONNECT));}catch(RuntimeException e){((IglaApp)getApplication()).error("Не удалось отключить VPN после раздачи");}
 }
 @Override public void onDestroy(){
  stopPhone();combinedActive=false;
  if(controller!=null)controller.stop();
  if(client!=null){client.cancelExternal();client.close();client=null;}
  if(wake!=null&&wake.isHeld())wake.release();wake=null;
  ready=false;busy=false;recovering=false;attachedActive=false;super.onDestroy();
 }
}
