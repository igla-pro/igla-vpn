package pro.igla.vpn;
import android.app.*;
import android.content.*;
import android.os.*;
import android.view.*;
import android.widget.*;
/** No profile secrets in intents or statistics. The profile list is selected locally. */
public final class GatewaySharingActivity extends Activity {
 private final Handler handler=new Handler(Looper.getMainLooper());private TextView report,warning;private Button wifi,usb,change,stop,recover,lab;private Spinner servers,engine,protection;private CheckBox phone;private int pendingConsent=-1;private static final int PHONE_CONSENT=419;private IglaApp app;
 private final Runnable tick=new Runnable(){public void run(){render();handler.postDelayed(this,1000);}};
 @Override public void onCreate(Bundle state){
  super.onCreate(state);app=(IglaApp)getApplication();ScrollView sc=new ScrollView(this);LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(20),dp(16),dp(20),dp(16));sc.addView(root);setContentView(sc);
  TextView title=new TextView(this);title.setText("Прозрачная VPN-раздача");title.setTextSize(24);root.addView(title);
  warning=new TextView(this);warning.setText("Экспериментальная защита Gateway, не системный Kill Switch. Возможен прямой выход через оператора до запуска, при сбое и смене сервера. Подключайте только доверенные устройства; IPv6 и DNS-утечки не исключены. Только мобильный upstream, Wi-Fi-клиент телефона выключен. При активном обычном VPN раздача использует его текущую сессию; в остальных случаях доступен диагностический режим. Совместный режим запускает отдельный VPN телефона; igLA и системный shell исключены для привязки к мобильной сети. IPv4 через VPN; IPv6 внутри туннеля блокируется.");root.addView(warning);
  servers=new Spinner(this);java.util.ArrayList<String> names=new java.util.ArrayList<>();for(int i=0;i<app.profiles.size();i++)names.add("#"+(i+1)+" · "+ProfileList.displayName(app.profiles.get(i)));
  ArrayAdapter<String> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,names);servers.setAdapter(a);if(!names.isEmpty())servers.setSelection(Math.max(0,Math.min(app.selected,names.size()-1)));root.addView(servers);
  engine=new Spinner(this);engine.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"Xray","sing-box"}));root.addView(engine);
  TextView protectionLabel=new TextView(this);protectionLabel.setText("Защита при сбое VPN");root.addView(protectionLabel);
  protection=new Spinner(this);protection.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"Выключена","Аварийно отключить раздачу","Восстановить VPN (до 2 попыток)"}));int saved=GatewaySharingService.busy?GatewaySharingService.protectionMode:getPreferences(MODE_PRIVATE).getInt("protection",0);protection.setSelection(GatewayProtectionPolicy.valid(saved)?saved:0);root.addView(protection);
  phone=new CheckBox(this);phone.setText("VPN также на телефоне (совместный режим)");phone.setChecked(GatewaySharingService.busy?GatewaySharingService.combinedActive:getPreferences(MODE_PRIVATE).getBoolean("phone",false));root.addView(phone);
  wifi=button(root,"Включить Wi-Fi-раздачу",()->consent(0));usb=button(root,"Включить USB-раздачу",()->consent(1));
  change=button(root,"Переключить сервер / ядро",()->new AlertDialog.Builder(this).setTitle("Сменить сервер").setMessage("Точка доступа остаётся включённой. Текущие соединения могут оборваться; прямой выход через оператора не исключён.").setNegativeButton("Отмена",null).setPositiveButton("Сменить",(d,w)->send(GatewaySharingService.SWITCH,-1,false)).show());
  stop=button(root,"Остановить раздачу",()->send(GatewaySharingService.STOP,-1,false));
  recover=button(root,"Восстановить сеть",()->send(GatewaySharingService.RECOVER,-1,false));
  lab=button(root,"Права Shizuku / Gateway Lab",()->startActivity(new Intent(this,GatewayLabActivity.class)));
  report=new TextView(this);report.setTextIsSelectable(true);report.setPadding(0,dp(16),0,dp(16));root.addView(report);button(root,"Экспорт диагностики",()->{Intent i=new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_SUBJECT,"igLA Gateway 0.9.9.23").putExtra(Intent.EXTRA_TEXT,report.getText()+"\n\n"+GatewayDiagnostics.snapshot());startActivity(Intent.createChooser(i,"Экспорт диагностики"));});button(root,"Назад",this::finish);
 }
 private int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
 private Button button(LinearLayout root,String label,Runnable run){Button b=new Button(this);b.setText(label);b.setOnClickListener(v->run.run());root.addView(b);return b;}
 private void consent(int type){
  if(GatewaySharingService.busy)return;
  CheckBox ack=new CheckBox(this);ack.setText("Я понимаю, что выбранная защита не гарантирует отсутствие утечек.");
  new AlertDialog.Builder(this).setTitle(type==0?"Включить Wi-Fi":"Включить USB").setMessage((type==0?"Будет использована системная точка доступа и её пароль.":"Подключите USB-кабель с передачей данных.")+" При остановке выбранная раздача выключается. Существующий downstream этого типа будет принят под управление; другие типы не изменяются.").setView(ack).setNegativeButton("Отмена",null).setPositiveButton("Включить",(d,w)->{if(ack.isChecked()){getPreferences(MODE_PRIVATE).edit().putInt("protection",protection.getSelectedItemPosition()).putBoolean("phone",phone.isChecked()).apply();startWithConsent(type);}}).show();
 }
 private void startWithConsent(int type){
  if(app.state==IglaApp.State.ACTIVE){send(GatewaySharingService.START,type,true);return;}
  if(phone.isChecked()){try{Intent i=android.net.VpnService.prepare(this);if(i!=null){pendingConsent=type;startActivityForResult(i,PHONE_CONSENT);return;}}catch(RuntimeException e){Toast.makeText(this,"Не удалось запросить VPN-разрешение",Toast.LENGTH_LONG).show();return;}}
  send(GatewaySharingService.START,type,true);
 }
 @Override protected void onActivityResult(int request,int result,Intent data){super.onActivityResult(request,result,data);if(request==PHONE_CONSENT){int type=pendingConsent;pendingConsent=-1;if(result==RESULT_OK&&GatewaySharingPolicy.validType(type))send(GatewaySharingService.START,type,true);}}
 private void send(String action,int type,boolean consent){
  try{Intent i=new Intent(this,GatewaySharingService.class).setAction(action).putExtra("type",type).putExtra("profile",servers.getSelectedItemPosition()).putExtra("sing",engine.getSelectedItemPosition()==1).putExtra("consent",consent).putExtra("protection",protection.getSelectedItemPosition()).putExtra("combined",phone.isChecked()).putExtra("attached",app.state==IglaApp.State.ACTIVE&&GatewaySharingService.START.equals(action));
   if(GatewaySharingService.START.equals(action)||GatewaySharingService.RECOVER.equals(action))startForegroundService(i);else startService(i);
  }catch(RuntimeException e){Toast.makeText(this,"Не удалось запустить Gateway: "+e.getClass().getSimpleName(),Toast.LENGTH_LONG).show();}
 }
 private String amount(String r,String key,boolean speed){try{long n=Long.parseLong(GatewayTunPolicy.field(r,key));if(n<0)return "недоступно";return speed?String.format(java.util.Locale.ROOT,"%.2f Мбит/с",n/1000000.0):String.format(java.util.Locale.ROOT,"%.2f МиБ",n/1048576.0);}catch(Exception e){return "—";}}
 private void render(){
  boolean busy=GatewaySharingService.busy,permitted=GatewaySharingService.allowed(this),pending=GatewaySharingService.prefs(this).getBoolean("pending",false);
  boolean eligible=permitted&&!pending&&!busy&&(app.state==IglaApp.State.IDLE||app.state==IglaApp.State.ACTIVE&&app.attachedSession!=null&&app.attachedSession.valid(this))&&!app.checking&&!app.importing&&!app.speedChecking&&!app.profiles.isEmpty();
  boolean active=app.state==IglaApp.State.ACTIVE;phone.setEnabled(!busy&&!active);servers.setEnabled(!active&&!busy);engine.setEnabled(!active&&!busy);protection.setEnabled(!busy);wifi.setEnabled(eligible);usb.setEnabled(eligible);change.setEnabled(busy&&GatewaySharingService.ready&&!GatewaySharingService.attachedActive);stop.setEnabled(busy&&!GatewaySharingService.recovering);recover.setEnabled(!busy&&permitted&&GatewaySharingPolicy.validType(GatewaySharingService.pendingType(this)));lab.setEnabled(!busy);
  String r=GatewaySharingService.status;String count=GatewayTunPolicy.field(r,"clients");report.setText((permitted?"Shizuku: права доступны":"Shizuku: запустите и разрешите доступ")+"\n"+(pending&&!busy?"Требуется восстановление\n":"")+"VPN телефона: "+GatewaySharingService.phoneStatus+"\nКлиенты: "+(count==null||"-1".equals(count)?"неизвестно":count)+"\nОтдача: "+amount(r,"uploadBps",true)+" / "+amount(r,"uploadBytes",false)+"\nЗагрузка: "+amount(r,"downloadBps",true)+" / "+amount(r,"downloadBytes",false)+"\nСчётчики TUN включают контрольные запросы; не учитывают возможный обход.\n\n"+r);
 }
 @Override protected void onResume(){super.onResume();GatewaySharingService.maybeRecover(this);handler.post(tick);}
 @Override protected void onPause(){handler.removeCallbacks(tick);super.onPause();}
}
