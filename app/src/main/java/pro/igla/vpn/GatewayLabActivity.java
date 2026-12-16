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
 private Button request;
 private boolean visible, installed;
 private final Shizuku.OnBinderReceivedListener received=()->runOnUiThread(this::refreshIfVisible);
 private final Shizuku.OnBinderDeadListener dead=()->runOnUiThread(this::refreshIfVisible);
 private final Shizuku.OnRequestPermissionResultListener permission=(code,grant)->{if(code==REQUEST)runOnUiThread(this::refreshIfVisible);};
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
  add(root,label("Цель: обычная Wi-Fi / USB-раздача через VPN без настройки клиентов. Сейчас проверяются только права. Маршруты и точка доступа не изменяются.",15,MUTED,false));
  result=label("Проверка…",15,INK,false);result.setBackground(shape(PANEL));result.setTag("gateway-result");add(root,result);
  request=action("Разрешить через Shizuku");request.setTag("gateway-authorize");request.setEnabled(false);request.setOnClickListener(v->requestAccess());add(root,request);
  Button open=action("Открыть Shizuku / инструкция");open.setOnClickListener(v->openManager());add(root,open);
  Button retry=action("Повторить проверку");retry.setOnClickListener(v->refresh());add(root,retry);
  Button copy=action("Копировать отчёт");copy.setOnClickListener(v->{
   android.content.ClipboardManager cm=getSystemService(android.content.ClipboardManager.class);
   if(cm!=null)cm.setPrimaryClip(android.content.ClipData.newPlainText("Gateway Lab",result.getText()));
  });add(root,copy);
  Button close=action("Назад");close.setOnClickListener(v->finish());add(root,close);
  setContentView(scroll);
 }
 @Override protected void onStart(){
  super.onStart();visible=true;
  Shizuku.addBinderReceivedListenerSticky(received);
  Shizuku.addBinderDeadListener(dead);
  Shizuku.addRequestPermissionResultListener(permission);
  refresh();
 }
 @Override protected void onResume(){super.onResume();refreshIfVisible();}
 @Override protected void onStop(){
  visible=false;Shizuku.removeBinderReceivedListener(received);Shizuku.removeBinderDeadListener(dead);
  Shizuku.removeRequestPermissionResultListener(permission);super.onStop();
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
  try{
   if(Build.VERSION.SDK_INT<30||!Shizuku.pingBinder()||Shizuku.getVersion()<13){refresh();return;}
   if(Shizuku.checkSelfPermission()==PackageManager.PERMISSION_GRANTED){refresh();return;}
   if(Shizuku.shouldShowRequestPermissionRationale()){
    Toast.makeText(this,"Разрешите igLA VPN в Shizuku вручную",Toast.LENGTH_LONG).show();return;
   }
   Shizuku.requestPermission(REQUEST);
  }catch(RuntimeException e){refresh();}
 }
 private void refresh(){
  if(result==null)return;
  boolean alive=false,granted=false,test=false,tether=false,settings=false,failed=false,canRequest=false;
  int version=-1,uid=-1;installed=false;
  try{getPackageManager().getPackageInfo("moe.shizuku.privileged.api",0);installed=true;}catch(PackageManager.NameNotFoundException ignored){}
  try{
   alive=Shizuku.pingBinder();
   if(alive){
    version=Shizuku.getVersion();
    if(version>=13){
     granted=Shizuku.checkSelfPermission()==PackageManager.PERMISSION_GRANTED;
     canRequest=!granted&&!Shizuku.shouldShowRequestPermissionRationale();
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
  request.setEnabled(Build.VERSION.SDK_INT>=30&&canRequest&&!failed);
  String status;
  switch(state){
   case UNSUPPORTED:status="Android ниже 11 — этап недоступен";break;
   case NOT_RUNNING:status="Запустите Shizuku";break;
   case OLD_SERVER:status="Требуется Shizuku API 13+";break;
   case NEED_PERMISSION:status="Нужно разрешение в Shizuku";break;
   case WRONG_UID:status="Этот эксперимент требует shell UID 2000 (без root)";break;
   case MISSING_PRIVILEGES:status="Нет необходимых системных прав";break;
   case CHECK_FAILED:status="Ошибка связи; повторите проверку";break;
   default:status="Права доступны. Шлюз ещё не проверен.";
  }
  String s=status+"\n\nAndroid API: "+Build.VERSION.SDK_INT+"\nShizuku установлен: "+yes(installed)+"\nBinder: "+yes(alive)
   +"\nВерсия API Shizuku: "+(version<0?"—":version)+"\nРазрешение: "+yes(granted)+"\nUID: "+(uid<0?"—":uid)
   +"\nMANAGE_TEST_NETWORKS: "+checked(uid,test)+"\nTETHER_PRIVILEGED: "+checked(uid,tether)
   +"\nNETWORK_SETTINGS: "+checked(uid,settings)
   +"\n\nTest TUN: не проверен\nВыбор upstream: не проверен\nПередача трафика / Kill Switch: не проверены\nРаздача Gateway: выключена";
  if(Build.VERSION.SDK_INT>=30&&Build.VERSION.SDK_INT<33)s+="\nAndroid 11–12L: зависит от модуля Tethering.";
  result.setText(s);
 }
 private static boolean remote(String name){return Shizuku.checkRemotePermission(name)==PackageManager.PERMISSION_GRANTED;}
 private static String yes(boolean v){return v?"да":"нет";}
 private static String checked(int uid,boolean v){return uid==2000?yes(v):"не проверено";}
}
