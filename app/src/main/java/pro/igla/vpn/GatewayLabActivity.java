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
 private static final int REQUEST=9041;private int BG,PANEL,INK,MUTED,BLUE;private IglaUi palette;
 private TextView result;
 private Button request,probeButton,userProbeButton,networkButton,upstreamButton,packetButton,coreXrayButton,coreSingButton,clientButton,systemButton,offlineButton,offlineResetButton,offlineXrayButton,offlineComplexButton,liveButton,onlineButton,externalButton,externalStopButton,manualButton,manualStopButton;
 private GatewayDirectTunProbe probe;
 private GatewayTunProbeClient userProbe;
 private String userTunReport="не проверен",networkReport="не проверена",upstreamReport="не проверен";
 private String tunReport="не проверен",packetReport="не проверен",xrayReport="не проверен",singReport="не проверен",clientReport="не проверен",systemReport="не проверена",offlineReport="не проверен",liveReport="LIVE_BLOCKED | "+GatewayLivePolicy.currentBlocker(),onlineReport="не проверен",externalReport="не проверен",manualReport="не проверен";
 private boolean externalRunning,manualRunning;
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
 private Button action(String s){Button b=new Button(this);b.setText(s);palette.action(b,false);return b;}
 private void add(LinearLayout parent,View child){
  LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.bottomMargin=dp(10);parent.addView(child,lp);
 }
 @Override public void onCreate(Bundle state){
  palette=IglaUi.load(this);setTheme(palette.theme());super.onCreate(state);BG=palette.bg;PANEL=palette.panel;INK=palette.ink;MUTED=palette.muted;BLUE=palette.blue;palette.bars(this);
  ScrollView scroll=new ScrollView(this);scroll.setBackgroundColor(BG);
  LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(16),dp(12),dp(16),dp(24));scroll.addView(root);
  root.setOnApplyWindowInsetsListener((v,insets)->{v.setPadding(dp(16)+insets.getSystemWindowInsetLeft(),dp(12)+insets.getSystemWindowInsetTop(),dp(16)+insets.getSystemWindowInsetRight(),dp(24)+insets.getSystemWindowInsetBottom());return insets;});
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
  if(GatewayCoreQaPolicy.deviceAllowed()){
   add(root,label("Диагностика телефона · сначала выключите VPN и раздачу. Ядра работают только с изолированным UDP-эхо. Для наблюдения клиента включите обычную системную точку доступа вручную после завершения тестов; её трафик не защищён этой диагностикой.",15,MUTED,false));
   coreXrayButton=action("Проверить Xray · изолированный Gateway TUN");coreXrayButton.setOnClickListener(v->startCore("Xray"));add(root,coreXrayButton);
   coreSingButton=action("Проверить sing-box · изолированный Gateway TUN");coreSingButton.setOnClickListener(v->startCore("sing-box"));add(root,coreSingButton);
   clientButton=action("Наблюдать обычную раздачу / клиентов · без изменений");clientButton.setOnClickListener(v->startClientObservation());add(root,clientButton);
   systemButton=action("Расширенная диагностика upstream / маршрутов");systemButton.setOnClickListener(v->startSystemDiagnostics());add(root,systemButton);
   if(GatewayOfflinePolicy.enabled()){
    add(root,label("Офлайн-эксперимент: авиарежим, Wi-Fi-клиент и Bluetooth выключены, USB/Ethernet отсоединены. Обычная точка доступа включена вручную; один тестовый клиент без других подключений. Только UDP-маркер, без интернета. После теста точка доступа выключается.",15,MUTED,false));
    offlineButton=action("Офлайн: проверить выбор Gateway TUN и UDP");offlineButton.setOnClickListener(v->startOffline(false));add(root,offlineButton);
    offlineXrayButton=action("Офлайн: Xray · двусторонний UDP");offlineXrayButton.setOnClickListener(v->startOffline(false,true));add(root,offlineXrayButton);
    onlineButton=action("Gateway · онлайн-тест обоих ядер");onlineButton.setOnClickListener(v->startOnline());add(root,onlineButton);
    manualButton=action("Gateway · обычная Wi-Fi-раздача (без Kill Switch)");manualButton.setOnClickListener(v->startManual());add(root,manualButton);
    manualStopButton=action("Остановить обычную раздачу");manualStopButton.setOnClickListener(v->{if(manualRunning&&userProbe!=null){manualReport="запрошена остановка";userProbe.stopManual();refresh();}});add(root,manualStopButton);
    externalButton=action("Gateway · внешний клиент IPv4 (изолированный эксперимент)");externalButton.setOnClickListener(v->startExternal());add(root,externalButton);
    externalStopButton=action("Остановить внешний эксперимент");externalStopButton.setOnClickListener(v->{if(externalRunning&&userProbe!=null){externalReport="запрошено аварийное отключение AP";userProbe.cancelExternal();refresh();}});add(root,externalStopButton);
    liveButton=action("Gateway · проверка допуска к интернету");liveButton.setOnClickListener(v->startLivePreflight());add(root,liveButton);
    offlineComplexButton=action("Комплексный офлайн-тест Gateway");offlineComplexButton.setOnClickListener(v->startOffline(false,true,true));add(root,offlineComplexButton);
    offlineResetButton=action("Восстановление: остановить раздачу и сбросить preference");offlineResetButton.setOnClickListener(v->startOffline(true));add(root,offlineResetButton);
   }
  }
  Button copy=action("Копировать отчёт");copy.setOnClickListener(v->{
   android.content.ClipboardManager cm=getSystemService(android.content.ClipboardManager.class);
   if(cm!=null)cm.setPrimaryClip(android.content.ClipData.newPlainText("Gateway Lab",result.getText()));
  });add(root,copy);
  Button close=action("Назад");close.setOnClickListener(v->onBackPressed());add(root,close);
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
     lastAction="Запустите Shizuku или разрешите igLA Rat VPN в разделе разрешённых приложений. Вернитесь и повторите проверку.";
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
 private void setCoreReport(String engine,String report){if("Xray".equals(engine))xrayReport=report;else singReport=report;}
 private void startCore(String engine){
  refresh();Button button="Xray".equals(engine)?coreXrayButton:coreSingButton;
  if(button==null||!button.isEnabled()||userProbe!=null||probe!=null)return;
  new android.app.AlertDialog.Builder(this).setTitle("Изолированный тест "+engine)
   .setMessage("Отключите VPN и раздачу, оставьте обычную сеть подключённой. Не включайте VPN или точку доступа до завершения. Только локальный UDP-отклик; настройки upstream не меняются.")
   .setNegativeButton("Отмена",null).setPositiveButton("Проверить",(d,w)->{
    refresh();if(!button.isEnabled()||userProbe!=null||probe!=null)return;
    try{
     GatewayTunProbeClient.CoreFixture fixture=GatewayCoreQaPolicy.fixture(engine);
     userProbe=new GatewayTunProbeClient(this,false,false,false,true,p->{setCoreReport(engine,p);refreshIfVisible();},r->{userProbe=null;setCoreReport(engine,r);refreshIfVisible();});
     userProbe.setCoreFixture(engine,fixture);setCoreReport(engine,"выполняется");refresh();userProbe.start();
    }catch(Exception e){if(userProbe!=null)userProbe.close();userProbe=null;setCoreReport(engine,"FAIL_CORE_START | "+e.getClass().getSimpleName());refresh();}
   }).show();
 }
 private void startClientObservation(){
  refresh();if(clientButton==null||!clientButton.isEnabled()||userProbe!=null||probe!=null)return;
  new android.app.AlertDialog.Builder(this).setTitle("Наблюдение внешнего клиента")
   .setMessage("Включите обычную точку доступа Android вручную, подключите свой второй телефон или ноутбук. VPN не включайте. Не передавайте чувствительные данные: это обычная раздача, не VPN. Снимок не изменяет настройки и не доказывает прохождение UDP через TUN.")
   .setNegativeButton("Отмена",null).setPositiveButton("Снять показания",(d,w)->{
    refresh();if(!clientButton.isEnabled()||userProbe!=null||probe!=null)return;
    clientReport="выполняется";userProbe=new GatewayTunProbeClient(this,false,true,p->{clientReport=p;refreshIfVisible();},r->{userProbe=null;clientReport=r;refreshIfVisible();});refresh();userProbe.start();
   }).show();
 }
 @Override public void onBackPressed(){if(userProbe!=null){Toast.makeText(this,"Дождитесь завершения проверки",Toast.LENGTH_SHORT).show();return;}super.onBackPressed();}
 private void startSystemDiagnostics(){
  refresh();if(systemButton==null||!systemButton.isEnabled()||userProbe!=null||probe!=null)return;
  new android.app.AlertDialog.Builder(this).setTitle("Системная диагностика без изменений")
   .setMessage("Можно проверить с выключенной раздачей или с обычной точкой доступа и своим клиентом. VPN должен быть выключен. Снимок собирает только структуру сетей, интерфейсы и число правил, без IP-адресов, MAC, SSID и сырых журналов. Не меняйте состояние сети до завершения.")
   .setNegativeButton("Отмена",null).setPositiveButton("Проверить",(d,w)->{
    refresh();if(!systemButton.isEnabled()||userProbe!=null||probe!=null)return;
    systemReport="выполняется";
    userProbe=new GatewayTunProbeClient(this,false,true,p->{systemReport=p;refreshIfVisible();},r->{userProbe=null;systemReport=r;refreshIfVisible();});
    userProbe.setSystemDiagnostics();refresh();userProbe.start();
   }).show();
 }
 private void startManual(){
  refresh();if(manualButton==null||!manualButton.isEnabled()||userProbe!=null||probe!=null)return;
  IglaApp app=(IglaApp)getApplication();if(app.profiles.isEmpty()||app.selected<0||app.selected>=app.profiles.size()){Toast.makeText(this,"Выберите VPN-профиль",Toast.LENGTH_LONG).show();return;}
  Profile p=app.profiles.get(app.selected);
  try{GatewayOnlineConfig.createManual(p,false);GatewayOnlineConfig.createManual(p,true);}catch(Exception e){manualReport="FAIL_PROFILE";refresh();return;}
  CheckBox consent=new CheckBox(this);consent.setText("Понимаю: интернет может идти напрямую через оператора, в том числе до запуска, при сбое и остановке. Защита от утечек отсутствует.");
  new android.app.AlertDialog.Builder(this).setTitle("Обычная Wi-Fi-раздача · эксперимент")
   .setMessage("Мобильный интернет включён; Wi-Fi STA, Bluetooth и VPN выключены. Включите обычную точку доступа, пока не подключайте ноутбук. Выберите ядро; подключите только одно устройство после MANUAL_READY или MANUAL_CLIENT_TEST_UNVERIFIED (проверка IP не подтверждена, только тестовые запросы). 180 секунд, без прокси. IPv4 TCP/UDP через ядро, IPv6 через ядро запрещён; системный обход не исключён. Только несекретные тесты. При выходе остановим AP и сбросим глобальный preference=false (старое значение неизвестно). При аварии выключите AP вручную.")
   .setView(consent).setNegativeButton("Отмена",null).setNeutralButton("Xray",(d,w)->{if(consent.isChecked())runManual(p,false);}).setPositiveButton("sing-box",(d,w)->{if(consent.isChecked())runManual(p,true);}).show();
 }
 private void runManual(Profile p,boolean sing){
  refresh();if(!manualButton.isEnabled()||userProbe!=null||probe!=null)return;
  if(!offlinePrefs().edit().putBoolean("pending",true).commit()){manualReport="FAIL_RECOVERY_MARKER";refresh();return;}
  manualRunning=true;manualReport="выполняется";getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
  userProbe=new GatewayTunProbeClient(this,false,true,r->{manualReport=r;refreshIfVisible();},r->{
   userProbe=null;manualRunning=false;manualReport=r;getWindow().clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
   if(GatewayTunPolicy.fieldTrue(r,"cleanupComplete")&&GatewayTunPolicy.fieldTrue(r,"tetherStopped")&&(!GatewayTunPolicy.fieldTrue(r,"preferenceMutationAttempted")||GatewayTunPolicy.fieldTrue(r,"preferenceResetAck")))offlinePrefs().edit().putBoolean("pending",false).commit();
   refreshIfVisible();
  });userProbe.setManualProfile(p,sing);refresh();userProbe.start();
 }
 private void startExternal(){
  refresh();if(externalButton==null||!externalButton.isEnabled()||userProbe!=null||probe!=null)return;
  IglaApp app=(IglaApp)getApplication();if(app.profiles.isEmpty()||app.selected<0||app.selected>=app.profiles.size()){Toast.makeText(this,"Выберите VPN-профиль в основном окне",Toast.LENGTH_LONG).show();return;}
  Profile profile=app.profiles.get(app.selected);
  try{GatewayOnlineConfig.create(profile,false,true);GatewayOnlineConfig.create(profile,true,true);}catch(Exception e){externalReport="FAIL_PROFILE";refresh();return;}
  final CheckBox confirm=new CheckBox(this);confirm.setText("Клиент изолирован в Linux netns iglaqa, firewall установлен ДО подключения. Только один клиент, без обычных приложений.");
  new android.app.AlertDialog.Builder(this).setTitle("Контролируемый онлайн-эксперимент")
   .setMessage("Только мобильные данные, Wi-Fi STA/Bluetooth/VPN выключены. Ручная точка доступа ap0 с одним изолированным клиентом. Используйте gateway-external-client.py из ZIP. Android может временно переключиться на оператора: тестовые пакеты могут выйти напрямую; это не Kill Switch. При выходе отключаем AP и сбрасываем preference=false (исходное значение неизвестно). Прямой тест IP и DNS-bootstrap speed.cloudflare.com, затем ограниченные HTTPS/DNS и 256 KiB upload/download. При прерывании немедленно выключите AP вручную.")
   .setView(confirm).setNegativeButton("Отмена",null).setPositiveButton("Запустить",(d,w)->{
    refresh();if(!confirm.isChecked()||!externalButton.isEnabled()||userProbe!=null||probe!=null)return;
    if(!offlinePrefs().edit().putBoolean("pending",true).commit()){externalReport="FAIL_RECOVERY_MARKER";refresh();return;}
    externalRunning=true;externalReport="выполняется";getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    userProbe=new GatewayTunProbeClient(this,false,true,p->{externalReport=p;refreshIfVisible();},r->{
     userProbe=null;externalRunning=false;externalReport=r;getWindow().clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
     if(GatewayTunPolicy.fieldTrue(r,"cleanupComplete")&&GatewayTunPolicy.fieldTrue(r,"tetherStopped")&&(!GatewayTunPolicy.fieldTrue(r,"preferenceMutationAttempted")||GatewayTunPolicy.fieldTrue(r,"preferenceResetAck")))offlinePrefs().edit().putBoolean("pending",false).commit();
     refreshIfVisible();
    });userProbe.setExternalProfile(profile);refresh();userProbe.start();
   }).show();
 }
 private void startOnline(){
  refresh();if(onlineButton==null||!onlineButton.isEnabled()||userProbe!=null||probe!=null)return;
  IglaApp app=(IglaApp)getApplication();if(app.profiles.isEmpty()||app.selected<0||app.selected>=app.profiles.size()){Toast.makeText(this,"Выберите VPN-профиль в основном окне",Toast.LENGTH_LONG).show();return;}
  Profile chosen=app.profiles.get(app.selected);
  try{GatewayOnlineConfig.create(chosen,false);GatewayOnlineConfig.create(chosen,true);}catch(Exception e){onlineReport="FAIL_PROFILE | выберите VLESS, VMess, Trojan или SS, поддерживаемый обоими ядрами";refresh();return;}
  new android.app.AlertDialog.Builder(this).setTitle("Изолированный онлайн-тест Gateway")
   .setMessage("Обычную раздачу и VPN выключить. Оставьте мобильные данные или Wi-Fi. Будет использован выбранный профиль с обоими ядрами и только фиксированные HTTPS/DNS запросы к Cloudflare. Возможен DNS-bootstrap адреса VPN-сервера. IP выхода попадёт в отчёт. Ноутбук не нужен; пользовательский трафик не пересылается. Это не проверка реального Kill Switch.")
   .setNegativeButton("Отмена",null).setNeutralButton("IPv4-only",(d,w)->runOnlineSelected(chosen,true)).setPositiveButton("Dual Stack",(d,w)->runOnlineSelected(chosen,false)).show();
 }
 private void runOnlineSelected(Profile chosen,boolean ipv4Only){
    refresh();if(!onlineButton.isEnabled()||userProbe!=null||probe!=null)return;
    onlineReport="выполняется";getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    userProbe=new GatewayTunProbeClient(this,false,false,false,true,p->{onlineReport=p;refreshIfVisible();},r->{userProbe=null;onlineReport=r;getWindow().clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);refreshIfVisible();});
    userProbe.setOnlineProfile(chosen);if(ipv4Only)userProbe.setOnlineIpv4Only();refresh();userProbe.start();
 }
 private void startLivePreflight(){
  refresh();if(liveButton==null||!liveButton.isEnabled()||userProbe!=null||probe!=null)return;
  new android.app.AlertDialog.Builder(this).setTitle("Допуск Gateway к интернету")
   .setMessage("Выключите обычную точку доступа и VPN. Можно оставить мобильный интернет включённым. Только чтение системных прав и фильтров; не меняет маршруты, не запускает раздачу и не отправляет тестовый трафик. До независимой проверки защиты интернет через Gateway заблокирован.")
   .setNegativeButton("Отмена",null).setPositiveButton("Проверить",(d,w)->{
    refresh();if(!liveButton.isEnabled()||userProbe!=null||probe!=null)return;
    liveReport="выполняется";
    userProbe=new GatewayTunProbeClient(this,false,true,p->{liveReport=p;refreshIfVisible();},r->{userProbe=null;liveReport=r;refreshIfVisible();});
    userProbe.setLivePreflight();refresh();userProbe.start();
   }).show();
 }
 private android.content.SharedPreferences offlinePrefs(){return getSharedPreferences("gateway_offline_recovery",MODE_PRIVATE);}
 private boolean recoveryRequired(){return offlinePrefs().getBoolean("pending",false);}
 private void startOffline(boolean reset){startOffline(reset,false);}
 private void startOffline(boolean reset,boolean xray){startOffline(reset,xray,false);}
 private void startOffline(boolean reset,boolean xray,boolean complex){
  refresh();Button b=reset?offlineResetButton:complex?offlineComplexButton:xray?offlineXrayButton:offlineButton;if(b==null||!b.isEnabled()||userProbe!=null||probe!=null)return;
  String msg=reset?"Оставьте авиарежим включённым, Wi-Fi-клиент и Bluetooth выключенными; отсоедините USB/Ethernet. Выключение точки доступа и сброс preference=false не восстанавливают неизвестное исходное значение.":"Включите авиарежим; выключите Wi-Fi-клиент и Bluetooth, отсоедините USB/Ethernet и отключите VPN. Вручную включите свою обычную точку доступа и подключите только один ноутбук; на нём отключите другие сети. Не включайте интернет до завершения и очистки. Отправляйте только IGLA-QA-UDP на 198.51.100.42:41413. Согласие: временно меняем глобальный preference, затем сбрасываем в false (исходное значение неизвестно) и выключаем точку доступа. Это не VPN и не проверка Kill Switch.";
  if(xray)msg=msg.replace("Отправляйте только IGLA-QA-UDP на 198.51.100.42:41413.","Отправьте тестовый nonce с ноутбука на 198.51.100.42:41413; проверьте ответ Xray и отправьте подтверждение. Только локальный echo, без VPN-сервера.");
   if(complex)msg=msg.replace("Отправьте тестовый nonce с ноутбука на 198.51.100.42:41413; проверьте ответ Xray и отправьте подтверждение. Только локальный echo, без VPN-сервера.","Только зарезервированный адрес 198.51.100.42, фиксированные тестовые порты, локальные серверы; до 6 минут.")+"\nКомплексный тест: запустите gateway-complex.ps1 на ноутбуке. Не включайте интернет до завершения."; 
   new android.app.AlertDialog.Builder(this).setTitle(reset?"Офлайн-восстановление":"Контролируемый офлайн-эксперимент")
   .setMessage(msg).setNegativeButton("Отмена",null).setPositiveButton(reset?"Согласен: сбросить false":"Согласен: тест и сброс false",(d,w)->{
    refresh();if(!b.isEnabled()||userProbe!=null||probe!=null)return;
    if(!offlinePrefs().edit().putBoolean("pending",true).commit()){offlineReport="FAIL_RECOVERY_MARKER";refresh();return;}
    offlineReport="выполняется; отправьте UDP-маркер с ноутбука";
    getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    userProbe=new GatewayTunProbeClient(this,false,true,p->{offlineReport=p+" | отправьте UDP-маркер; не включайте интернет";refreshIfVisible();},r->{
     userProbe=null;offlineReport=r;getWindow().clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
     boolean clean=GatewayTunPolicy.fieldTrue(r,"cleanupComplete");
     boolean attempted=GatewayTunPolicy.fieldTrue(r,"preferenceMutationAttempted");
     // An interrupted recovery must never clear an older unresolved mutation.
     if(clean&&(!reset||r.startsWith("PASS_OFFLINE_RESET"))&&(!attempted||GatewayTunPolicy.fieldTrue(r,"preferenceResetAck")))offlinePrefs().edit().putBoolean("pending",false).commit();
     refreshIfVisible();
    });
    if(complex)userProbe.setOfflineComplex();else if(xray)userProbe.setOfflineXray();else userProbe.setOfflineExperiment(reset);refresh();userProbe.start();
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
  boolean canProbe=!GatewaySharingService.blocksVpn(this)&&probe==null&&userProbe==null&&!GatewayDirectTunProbe.busy()&&!failed&&GatewayTunPolicy.allowed(Build.VERSION.SDK_INT,granted,uid,test,idle);
  if(probeButton!=null)probeButton.setEnabled(canProbe);
  if(userProbeButton!=null)userProbeButton.setEnabled(canProbe);
  if(networkButton!=null)networkButton.setEnabled(canProbe&&settings);
  if(upstreamButton!=null)upstreamButton.setEnabled(canProbe&&settings&&tether);
  if(packetButton!=null)packetButton.setEnabled(canProbe&&settings&&tether&&Build.VERSION.SDK_INT==35);
  boolean device=canProbe&&settings&&tether&&GatewayCoreQaPolicy.deviceAllowed();
  if(coreXrayButton!=null)coreXrayButton.setEnabled(device);
  if(coreSingButton!=null)coreSingButton.setEnabled(device);
  if(clientButton!=null)clientButton.setEnabled(device);
  if(systemButton!=null)systemButton.setEnabled(device);
  boolean recovery=recoveryRequired();
  if(offlineButton!=null)offlineButton.setEnabled(device&&!recovery);
  if(offlineResetButton!=null)offlineResetButton.setEnabled(device&&recovery);
   if(offlineXrayButton!=null)offlineXrayButton.setEnabled(device&&!recovery);
   if(offlineComplexButton!=null)offlineComplexButton.setEnabled(device&&!recovery);
   if(liveButton!=null)liveButton.setEnabled(device&&!recovery);
   if(manualButton!=null)manualButton.setEnabled(device&&!recovery&&!((IglaApp)getApplication()).checking&&!((IglaApp)getApplication()).importing);
   if(manualStopButton!=null)manualStopButton.setEnabled(manualRunning&&userProbe!=null);
   if(externalButton!=null)externalButton.setEnabled(device&&!recovery&&!((IglaApp)getApplication()).checking&&!((IglaApp)getApplication()).importing);
   if(externalStopButton!=null)externalStopButton.setEnabled(externalRunning&&userProbe!=null);
   if(onlineButton!=null)onlineButton.setEnabled(device&&!recovery&&!((IglaApp)getApplication()).checking&&!((IglaApp)getApplication()).importing);
  if(recovery){
   if(packetButton!=null)packetButton.setEnabled(false);
   if(networkButton!=null)networkButton.setEnabled(false);
   if(userProbeButton!=null)userProbeButton.setEnabled(false);
   if(probeButton!=null)probeButton.setEnabled(false);
   if(coreXrayButton!=null)coreXrayButton.setEnabled(false);
   if(coreSingButton!=null)coreSingButton.setEnabled(false);
  }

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
   case NOT_RUNNING:status=installed?"Shizuku не передал Binder. Убедитесь, что служба запущена. Если она уже запущена, закройте igLA Rat VPN и запустите снова; при необходимости перезапустите Shizuku.":"Shizuku не установлен";break;
   case OLD_SERVER:status="Требуется Shizuku API 13+";break;
   case NEED_PERMISSION:status=rationale?"Запрос ранее запрещён. Разрешите igLA Rat VPN вручную в Shizuku.":"Нужно разрешение в Shizuku";break;
   case WRONG_UID:status="Этот эксперимент требует shell UID 2000 (без root)";break;
   case MISSING_PRIVILEGES:status="Нет необходимых системных прав";break;
   case CHECK_FAILED:status="Ошибка связи; повторите проверку";break;
   default:status="Права доступны. Шлюз ещё не проверен.";
  }
  String s=status+"\n\nigLA Rat VPN: "+BuildConfig.VERSION_NAME+" ("+BuildConfig.VERSION_CODE+")"+"\nAndroid API: "+Build.VERSION.SDK_INT+"\nShizuku установлен: "+yes(installed)+"\nBinder: "+yes(alive)
   +"\nВерсия приложения Shizuku: "+managerVersion+" ("+managerCode+")"+"\nВерсия API Shizuku: "+(version<0?"—":version)+"\nРазрешение: "+yes(granted)+"\nЗапрет повторного запроса: "+yes(rationale)+"\nUID: "+(uid<0?"—":uid)
   +"\nMANAGE_TEST_NETWORKS: "+checked(uid,test)+"\nTETHER_PRIVILEGED: "+checked(uid,tether)
   +"\nNETWORK_SETTINGS: "+checked(uid,settings)
   +"\n\nTest TUN · Direct Binder: "+tunReport+"\nTest TUN · UserService: "+userTunReport+"\nTest Network: "+networkReport+"\nДля регистрации сети отключите VPN и раздачу.\nAPI upstream: "+upstreamReport+"\nИзолированный UDP TUN: "+packetReport+"\nВыбор upstream: не выполнялся\nПередача трафика / Kill Switch: не проверены\nРаздача Gateway: выключена";
  if(GatewayCoreQaPolicy.deviceAllowed())s+="\n\nXray · изолированный TUN: "+xrayReport+"\nsing-box · изолированный TUN: "+singReport+"\nВнешний клиент · обычная раздача: "+clientReport+"\nРасширенная системная диагностика: "+systemReport+"\nИзменение upstream: только отдельный офлайн-эксперимент. UDP через VPN и Kill Switch: не доказаны.";
  if(GatewayOfflinePolicy.enabled())s+="\nИзолированный онлайн-тест: "+onlineReport+"\nОбычная Wi-Fi-раздача: "+manualReport+"\nВнешний онлайн-эксперимент: "+externalReport+"\nДопуск к интернету: "+liveReport+"\nОфлайн upstream: "+offlineReport+"\nНезавершённое восстановление: "+yes(recoveryRequired())+(recoveryRequired()?"\nНе включайте интернет. Если тест прерван, выключите точку доступа и выполните офлайн-восстановление.":"");
  if(Build.VERSION.SDK_INT>=30&&Build.VERSION.SDK_INT<33)s+="\nAndroid 11–12L: зависит от модуля Tethering.";
  if(GatewayTunPolicy.transsionRegressionCandidate(managerVersion))s+="\n\nShizuku 13.6.0: известны сбои UserService на некоторых MediaTek/Transsion (issues #2048, #1198). Для сравнения можно вручную проверить официальный 13.5.4. Не переустанавливайте автоматически.";
  if(!lastAction.isEmpty())s+="\n\nПоследнее действие: "+lastAction;
  result.setText(s);
 }
 private static boolean remote(String name){return Shizuku.checkRemotePermission(name)==PackageManager.PERMISSION_GRANTED;}
 private static String yes(boolean v){return v?"да":"нет";}
 private static String checked(int uid,boolean v){return uid==2000?yes(v):"не проверено";}
}
