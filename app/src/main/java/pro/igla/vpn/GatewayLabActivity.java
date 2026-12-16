package pro.igla.vpn;

import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.View;
import android.widget.*;
import rikka.shizuku.Shizuku;

/** Explicit, read-only Shizuku preflight. Does not start tethering or change system routes. */
public final class GatewayLabActivity extends Activity {
 private static final int REQUEST=9041, BG=0xff0c1530, PANEL=0xff162747, INK=0xfff1f6ff, MUTED=0xffb8cbea, BLUE=0xff91c7ff;
 private TextView result;
 private Button request,probeButton,userProbeButton,networkButton,upstreamButton,packetButton;
 private GatewayDirectTunProbe probe;
 private GatewayTunProbeClient userProbe;
 private String userTunReport="не проверен",networkReport="не проверена",upstreamReport="не проверен";
 private String tunReport="не проверен",packetReport="не проверен";
 private boolean visible, installed, pending;
 private String lastAction="";
 private GatewayLabPolicy.Action next=GatewayLabPolicy.Action.OPEN_MANAGER;
 private final android.os.Handler handler=new android.os.Handler(android.os.Looper.getMainLooper());
 private final Runnable timeout=()->{pending=false;lastAction="Ответ Shizuku не получен. Проверьте разрешённые приложения и повторите запрос.";refreshIfVisible();};
 private final Shizuku.OnBinderReceivedListener received=()->runOnUiThread(this::refreshIfVisible);
 private final Shizuku.OnBinderDeadListener dead=()->runOnUiThread(()->{pending=false;handler.removeCallbacks(timeout);lastAction="Соединение с Shizuku потеряно. Запустите его заново.";refreshIfVisible();});
 private final Shizuku.OnRequestPermissionResultListener permission=(code,grant)->{if(code==REQUEST)runOnUiThread(()->{
  pending=false;handler.removeCallbacks(timeout);
  lastAction=grant==PackageManager.PERMISSION_GRANTED?"Разрешение получено.":"Разрешение отклонено. Проверьте список разрешённых приложений в Shizuku.";
  refreshIfVisible();
 });};
 private int dp(int x){return Math.round(x*getResources().getDisplayMetrics().density);}
 private TextView label(String s,int size,int color,boolean bold){
  TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(color);
  if(bold)t.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
  t.setPadding(dp(12),dp(10),dp(12),dp(10));return t;
 }
 private GradientDrawable shape(int c){GradientDrawable d=new GradientDrawable();d.setColor(c);d.setCornerRadius(dp(14));return d;}
 private Button action(String s){Button b=new Button(this);b.setText(s);b.setAllCaps(false);b.setTextColor(BLUE);b.setBackground(shape(PANEL));b.setMinHeight(dp(48));return b;}
 private void add(LinearLayout parent,View child){
  LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.bottomMargin=dp(10);parent.addView(child,lp);
 }
 @Override public void onCreate(Bundle state){
  super.onCreate(state);
  getWindow().setStatusBarColor(BG);getWindow().setNavigationBarColor(BG);
  ScrollView scroll=new ScrollView(this);scroll.setBackgroundColor(BG);
  LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(16),dp(12),dp(16),dp(24));scroll.addView(root);
  add(root,label("igLA  /  Gateway Lab",24,INK,true));
  add(root,label("Shizuku · предварительная диагностика",16,BLUE,true));
  add(root,label("Цель: обычная Wi-Fi / USB-раздача через VPN без настройки клиентов. Проверяются права и временный TUN двумя независимыми способами: UserService и Direct Binder. Новый тест регистрирует временную изолированную сеть без выбора upstream. Отключите VPN и точку доступа перед тестом.",15,MUTED,false));
  result=label("Проверка…",15,INK,false);result.setBackground(shape(PANEL));result.setTag("gateway-result");add(root,result);
  request=action("Разрешить через Shizuku");request.setTag("gateway-authorize");request.setEnabled(true);request.setOnClickListener(v->requestAccess());add(root,request);
  Button open=action("Открыть Shizuku / инструкция");open.setOnClickListener(v->openManager());add(root,open);
  Button retry=action("Повторить проверку");retry.setOnClickListener(v->refresh());add(root,retry);
  probeButton=action("Проверить Test TUN · Direct Binder");probeButton.setTag("gateway-tun-probe");
  probeButton.setEnabled(false);probeButton.setOnClickListener(v->startProbe());add(root,probeButton);
  userProbeButton=action("Проверить Test TUN · UserService");userProbeButton.setTag("gateway-user-tun-probe");
  userProbeButton.setEnabled(false);userProbeButton.setOnClickListener(v->startUserProbe());add(root,userProbeButton);
  networkButton=action("Проверить регистрацию Test Network");networkButton.setTag("gateway-network-probe");
  networkButton.setEnabled(false);networkButton.setOnClickListener(v->startNetworkProbe());add(root,networkButton);
  upstreamButton=action("Проверить API upstream · без изменения сети");upstreamButton.setTag("gateway-upstream-probe");upstreamButton.setEnabled(false);upstreamButton.setOnClickListener(v->startUpstreamProbe());add(root,upstreamButton);
  packetButton=action("Проверить пакеты TUN · изолированный UDP");packetButton.setTag("gateway-packet-probe");packetButton.setEnabled(false);packetButton.setOnClickListener(v->startPacketProbe());add(root,packetButton);
  Button copy=action("Копировать отчёт");copy.setOnClickListener(v->{
   android.content.ClipboardManager cm=getSystemService(android.content.ClipboardManager.class);
   if(cm!=null)cm.setPrimaryClip(android.content.ClipData.newPlainText("Gateway Lab",result.getText()));
  });add(root,copy);
  Button close=action("Назад");close.setOnClickListener(v->finish());add(root,close);
  setContentView(scroll);
  // Keep the permission listener alive when Shizuku's confirmation activity covers this screen.
  Shizuku.addBinderReceivedListenerSticky(received);
  Shizuku.addBinderDeadListener(dead);
  Shizuku.addRequestPermissionResultListener(permission);
 }
 @Override protected void onStart(){super.onStart();visible=true;refresh();}
 @Override protected void onResume(){super.onResume();refreshIfVisible();}
 @Override protected void onStop(){visible=false;super.onStop();}
 @Override protected void onDestroy(){
  visible=false;handler.removeCallbacks(timeout);
  if(probe!=null){probe.close();probe=null;}
  if(userProbe!=null){userProbe.close();userProbe=null;}
  Shizuku.removeBinderReceivedListener(received);Shizuku.removeBinderDeadListener(dead);
  Shizuku.removeRequestPermissionResultListener(permission);super.onDestroy();
 }
 private void refreshIfVisible(){if(visible)refresh();}
 private void openManager(){
  try{
   Intent launch=getPackageManager().getLaunchIntentForPackage("moe.shizuku.privileged.api");
   if(launch!=null){startActivity(launch);return;}
   startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse("https://shizuku.rikka.app/guide/setup/")));
  }catch(RuntimeException e){Toast.makeText(this,"Не удалось открыть Shizuku",Toast.LENGTH_SHORT).show();}
 }
 private void requestAccess(){
  refresh();
  try{
   switch(next){
    case OPEN_MANAGER:
     lastAction="Запустите Shizuku или разрешите igLA VPN в разделе разрешённых приложений. Вернитесь и повторите проверку.";
     refresh();openManager();return;
    case REFRESH:refresh();return;
    case UNSUPPORTED:Toast.makeText(this,"Требуется Android 11+",Toast.LENGTH_SHORT).show();return;
    case PENDING:return;
    case REQUEST_PERMISSION:
     // Recheck immediately: the binder can die between rendering and the click.
     if(!Shizuku.pingBinder()){refresh();return;}
     if(Shizuku.checkSelfPermission()==PackageManager.PERMISSION_GRANTED){refresh();return;}
     if(Shizuku.shouldShowRequestPermissionRationale()){refresh();openManager();return;}
     pending=true;lastAction="Запрос отправлен. Подтвердите разрешение в окне Shizuku.";
     handler.removeCallbacks(timeout);handler.postDelayed(timeout,20000);
     refresh();Shizuku.requestPermission(REQUEST);return;
   }
  }catch(RuntimeException e){
   pending=false;handler.removeCallbacks(timeout);
   lastAction="Ошибка запроса: "+e.getClass().getSimpleName()+". Перезапустите Shizuku или проверьте список разрешённых приложений.";
   refresh();
  }
 }
 private void startProbe(){
  refresh();
  if(!probeButton.isEnabled()||probe!=null)return;
  tunReport="выполняется";
  probe=new GatewayDirectTunProbe(progress->{tunReport=progress;refreshIfVisible();},report->{probe=null;tunReport=report;refreshIfVisible();});
  refresh();probe.start();
 }
 private void startUserProbe(){
  refresh();
  if(!userProbeButton.isEnabled()||userProbe!=null||probe!=null)return;
  userTunReport="выполняется";
  userProbe=new GatewayTunProbeClient(this,progress->{userTunReport=progress;refreshIfVisible();},report->{userProbe=null;userTunReport=report;refreshIfVisible();});
  refresh();userProbe.start();
 }
 private void startNetworkProbe(){
  refresh();
  if(!networkButton.isEnabled()||userProbe!=null||probe!=null)return;
  new android.app.AlertDialog.Builder(this).setTitle("Изолированная тестовая сеть")
   .setMessage("Отключите VPN и Wi-Fi/USB/Ethernet-раздачу. Тест создаст временную сеть без передачи трафика и удалит её. Не включайте раздачу до завершения.")
   .setNegativeButton("Отмена",null).setPositiveButton("Проверить",(dialog,which)->{
    refresh();
    if(!networkButton.isEnabled()||userProbe!=null||probe!=null)return;
    networkReport="выполняется";
    userProbe=new GatewayTunProbeClient(this,true,progress->{networkReport=progress;refreshIfVisible();},report->{userProbe=null;networkReport=report;refreshIfVisible();});
    refresh();userProbe.start();
   }).show();
 }
 private void startUpstreamProbe(){
  refresh();
  if(!upstreamButton.isEnabled()||userProbe!=null||probe!=null)return;
  upstreamReport="выполняется";
  userProbe=new GatewayTunProbeClient(this,false,true,progress->{upstreamReport=progress;refreshIfVisible();},report->{userProbe=null;upstreamReport=report;refreshIfVisible();});
  refresh();userProbe.start();
 }
 private void startPacketProbe(){
  refresh();
  if(!packetButton.isEnabled()||userProbe!=null||probe!=null)return;
  new android.app.AlertDialog.Builder(this).setTitle("Изолированный тест пакетов")
   .setMessage("Отключите VPN и раздачу. Тест передаёт только синтетический UDP-пакет внутри временной сети, без интернета и без изменения upstream. После проверки сеть удаляется.")
   .setNegativeButton("Отмена",null).setPositiveButton("Проверить",(d,w)->{
    refresh();if(!packetButton.isEnabled()||userProbe!=null||probe!=null)return;
    packetReport="выполняется";
    userProbe=new GatewayTunProbeClient(this,false,false,false,true,p->{packetReport=p;refreshIfVisible();},r->{userProbe=null;packetReport=r;refreshIfVisible();});
    refresh();userProbe.start();
   }).show();
 }
 private void refresh(){
  if(result==null)return;
  boolean alive=false,granted=false,test=false,tether=false,settings=false,failed=false,rationale=false;
  int version=-1,uid=-1;installed=false;
  String managerVersion="—";long managerCode=-1;
  try{
   android.content.pm.PackageInfo info=getPackageManager().getPackageInfo("moe.shizuku.privileged.api",0);
   installed=true;managerVersion=info.versionName==null?"—":info.versionName;
   managerCode=Build.VERSION.SDK_INT>=28?info.getLongVersionCode():info.versionCode;
  }catch(PackageManager.NameNotFoundException ignored){}
  try{
   alive=Shizuku.pingBinder();
   if(alive){
    version=Shizuku.getVersion();
    if(version>=13){
     granted=Shizuku.checkSelfPermission()==PackageManager.PERMISSION_GRANTED;
     rationale=!granted&&Shizuku.shouldShowRequestPermissionRationale();
     if(granted){
      uid=Shizuku.getUid();
      if(uid==2000){
       test=remote("android.permission.MANAGE_TEST_NETWORKS");
       tether=remote("android.permission.TETHER_PRIVILEGED");
       settings=remote("android.permission.NETWORK_SETTINGS");
      }
     }
    }
   }
  }catch(RuntimeException e){failed=true;}
  GatewayLabPolicy.State state=GatewayLabPolicy.evaluate(Build.VERSION.SDK_INT,alive,version,granted,uid,test,tether,failed);
  if(!alive||granted){pending=false;handler.removeCallbacks(timeout);}
  next=GatewayLabPolicy.action(Build.VERSION.SDK_INT,alive,version,granted,rationale,failed,pending);
  request.setEnabled(next!=GatewayLabPolicy.Action.PENDING);
  boolean idle=((IglaApp)getApplication()).state==IglaApp.State.IDLE;
  boolean canProbe=probe==null&&userProbe==null&&!GatewayDirectTunProbe.busy()&&!failed&&GatewayTunPolicy.allowed(Build.VERSION.SDK_INT,granted,uid,test,idle);
  if(probeButton!=null)probeButton.setEnabled(canProbe);
  if(userProbeButton!=null)userProbeButton.setEnabled(canProbe);
  if(networkButton!=null)networkButton.setEnabled(canProbe&&settings);
  if(upstreamButton!=null)upstreamButton.setEnabled(canProbe&&settings&&tether);
  if(packetButton!=null)packetButton.setEnabled(canProbe&&settings&&tether&&Build.VERSION.SDK_INT==35);

  switch(next){
   case OPEN_MANAGER:request.setText(rationale?"Разрешить вручную в Shizuku":(installed?"Открыть Shizuku":"Установить Shizuku"));break;
   case REQUEST_PERMISSION:request.setText("Разрешить через Shizuku");break;
   case REFRESH:request.setText(granted?"Разрешение получено · проверить":"Повторить диагностику");break;
   case PENDING:request.setText("Ожидаем подтверждение…");break;
   default:request.setText("Требуется Android 11+");
  }
  String status;
  switch(state){
   case UNSUPPORTED:status="Android ниже 11 — этап недоступен";break;
   case NOT_RUNNING:status=installed?"Shizuku не передал Binder. Убедитесь, что служба запущена. Если она уже запущена, закройте igLA VPN и запустите снова; при необходимости перезапустите Shizuku.":"Shizuku не установлен";break;
   case OLD_SERVER:status="Требуется Shizuku API 13+";break;
   case NEED_PERMISSION:status=rationale?"Запрос ранее запрещён. Разрешите igLA VPN вручную в Shizuku.":"Нужно разрешение в Shizuku";break;
   case WRONG_UID:status="Этот эксперимент требует shell UID 2000 (без root)";break;
   case MISSING_PRIVILEGES:status="Нет необходимых системных прав";break;
   case CHECK_FAILED:status="Ошибка связи; повторите проверку";break;
   default:status="Права доступны. Шлюз ещё не проверен.";
  }
  String s=status+"\n\nigLA VPN: "+BuildConfig.VERSION_NAME+" ("+BuildConfig.VERSION_CODE+")"+"\nAndroid API: "+Build.VERSION.SDK_INT+"\nShizuku установлен: "+yes(installed)+"\nBinder: "+yes(alive)
   +"\nВерсия приложения Shizuku: "+managerVersion+" ("+managerCode+")"+"\nВерсия API Shizuku: "+(version<0?"—":version)+"\nРазрешение: "+yes(granted)+"\nЗапрет повторного запроса: "+yes(rationale)+"\nUID: "+(uid<0?"—":uid)
   +"\nMANAGE_TEST_NETWORKS: "+checked(uid,test)+"\nTETHER_PRIVILEGED: "+checked(uid,tether)
   +"\nNETWORK_SETTINGS: "+checked(uid,settings)
   +"\n\nTest TUN · Direct Binder: "+tunReport+"\nTest TUN · UserService: "+userTunReport+"\nTest Network: "+networkReport+"\nДля регистрации сети отключите VPN и раздачу.\nAPI upstream: "+upstreamReport+"\nИзолированный UDP TUN: "+packetReport+"\nВыбор upstream: не выполнялся\nПередача трафика / Kill Switch: не проверены\nРаздача Gateway: выключена";
  if(Build.VERSION.SDK_INT>=30&&Build.VERSION.SDK_INT<33)s+="\nAndroid 11–12L: зависит от модуля Tethering.";
  if(GatewayTunPolicy.transsionRegressionCandidate(managerVersion))s+="\n\nShizuku 13.6.0: известны сбои UserService на некоторых MediaTek/Transsion (issues #2048, #1198). Для сравнения можно вручную проверить официальный 13.5.4. Не переустанавливайте автоматически.";
  if(!lastAction.isEmpty())s+="\n\nПоследнее действие: "+lastAction;
  result.setText(s);
 }
 private static boolean remote(String name){return Shizuku.checkRemotePermission(name)==PackageManager.PERMISSION_GRANTED;}
 private static String yes(boolean v){return v?"да":"нет";}
 private static String checked(int uid,boolean v){return uid==2000?yes(v):"не проверено";}
}
