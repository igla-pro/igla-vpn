package pro.igla.vpn;
import android.app.*;
import android.content.*;
import android.os.*;
import android.widget.*;
import android.view.*;
import java.util.*;
/** User-triggered test only. Per-profile engine comparison stays in process memory. */
public final class UdpCallTestActivity extends Activity {
 private IglaUi palette;private TextView report,heading;private Button run,copy,observe,arm;private volatile UdpCallProbe probe;private int generation;private boolean destroyed;
 private static Profile priorProfile;private static final LinkedHashMap<String,String> results=new LinkedHashMap<>();
 @Override protected void onCreate(Bundle saved){
  palette=IglaUi.load(this);setTheme(palette.theme());super.onCreate(saved);palette.bars(this);
  ScrollView sc=new ScrollView(this);sc.setBackgroundColor(palette.bg);LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(16),dp(16),dp(16),dp(20));sc.addView(root);setContentView(sc);
  root.setOnApplyWindowInsetsListener((v,insets)->{v.setPadding(dp(16)+insets.getSystemWindowInsetLeft(),dp(16)+insets.getSystemWindowInsetTop(),dp(16)+insets.getSystemWindowInsetRight(),dp(20)+insets.getSystemWindowInsetBottom());return insets;});
  heading=label("UDP / звонки",25);palette.space(root,heading);
  TextView info=label("STUN, параллельные UDP-сокеты, серии пакетов, TURN/QUIC UDP 443, TCP/TLS, IPv4/IPv6. Используется только текущий VPN. Для сравнения выполните тест на одном сервере через Xray и sing-box.",15);info.setTextColor(palette.muted);palette.space(root,info);
  run=button(root,"Запустить UDP / TCP-тест",true,()->{if(probe!=null){stop();return;}consent();});
  arm=button(root,"Уровень журнала при следующем подключении",false,this::armLogs);
  observe=button(root,CallLogDiagnostics.observing()?"Завершить наблюдение":"Начать наблюдение за звонком",false,this::observeCall);
  button(root,"Журнал звонков · сравнение ядер",false,()->startActivity(new Intent(this,CallJournalActivity.class)));
  report=label("Результатов пока нет",14);report.setTextIsSelectable(false);report.setPadding(dp(14),dp(12),dp(14),dp(12));report.setBackground(palette.shape(this,palette.panel,16,true));palette.space(root,report);
  copy=button(root,"Копировать отчёт",false,this::copyReport);button(root,"Назад",false,this::finish);
  refreshHistory();
 }
 private void copyReport(){
  String value=report.getText().toString();
  if(value.length()>150000){Toast.makeText(this,"Большой журнал: откройте Журнал звонков и экспортируйте TXT",Toast.LENGTH_LONG).show();return;}
  new AlertDialog.Builder(this).setTitle("Копирование отчёта").setMessage("Журнал без маскировки может содержать IP, домены, UUID и ключи. Проверьте получателя перед отправкой.").setNegativeButton("Отмена",null).setPositiveButton("Копировать",(d,w)->{
   android.content.ClipboardManager cm=getSystemService(android.content.ClipboardManager.class);if(cm!=null){ClipData clip=ClipData.newPlainText("igLA UDP",value);android.os.PersistableBundle extras=new android.os.PersistableBundle();extras.putBoolean("android.content.extra.IS_SENSITIVE",true);clip.getDescription().setExtras(extras);cm.setPrimaryClip(clip);}
  }).show();
 }
 private void armLogs(){
  String[] labels={"Warning — предупреждения","Info — события соединений","Debug — расширенная диагностика"};
  final int[] selected={0};
  new AlertDialog.Builder(this).setTitle("Журнал Xray / sing-box").setSingleChoiceItems(labels,0,(d,w)->selected[0]=w)
   .setMessage(null).setNegativeButton("Отмена",null).setPositiveButton("Продолжить",(d,w)->new AlertDialog.Builder(this)
    .setTitle("Временное журналирование").setMessage("Переподключите выбранное ядро в течение 10 минут. Нативный системный журнал может содержать адреса или параметры. Полный текст сообщений процесса igLA сохраняется без маскировки вместе с временем, тегом, PID и TID. Может содержать секреты; экспорт только по вашему действию. В течение одного сеанса будут также записываться файлы журнала ядра во внутреннем кэше приложения, включая адреса соединений и ошибки. После остановки ядра файлы удаляются; сохранённые наблюдения остаются в памяти. Размер файлов периодически ограничивается. Подробный режим действует на один сеанс.")
    .setNegativeButton("Отмена",null).setPositiveButton("Включить",(confirm,which)->{CallLogDiagnostics.arm(CallLogPolicy.Level.values()[selected[0]]);Toast.makeText(this,"Переподключите VPN",Toast.LENGTH_LONG).show();}).show()).show();
 }
 private void observeCall(){
  if(CallLogDiagnostics.observing()){
   observe.setEnabled(false);new Thread(()->{
    String value;try{value=CallLogDiagnostics.finish();}catch(Exception e){value="Журнал недоступен: "+e.getClass().getSimpleName();}
    final String text=value;runOnUiThread(()->{if(destroyed)return;observe.setEnabled(true);observe.setText("Начать наблюдение за звонком");report.append("\n\n"+(text.length()>100000?"Наблюдение сохранено. Полный текст доступен в Журнале звонков (экспорт TXT).":text));copy.setEnabled(true);});
   },"igla-call-log").start();return;
  }
  IglaApp app=(IglaApp)getApplication();
  if(app.state!=IglaApp.State.ACTIVE){Toast.makeText(this,"Сначала подключите VPN",Toast.LENGTH_SHORT).show();return;}
  new AlertDialog.Builder(this).setTitle("Наблюдение за звонком").setMessage("После запуска откройте Telegram, попробуйте позвонить, вернитесь сюда и завершите наблюдение. Записывается интервал процесса igLA, без перехвата звонка. Уровень журнала текущего сеанса: "+CallLogDiagnostics.activeLevel()).setNegativeButton("Отмена",null).setPositiveButton("Начать",(d,w)->{CallLogDiagnostics.start(app.activeEngine);observe.setText("Завершить наблюдение");}).show();
 }
 private int dp(int n){return palette.dp(this,n);}
 private TextView label(String t,int size){TextView v=new TextView(this);v.setText(t);v.setTextSize(size);v.setTextColor(palette.ink);return v;}
 private Button button(LinearLayout root,String t,boolean primary,Runnable action){Button b=new Button(this);b.setText(t);palette.action(b,primary);b.setOnClickListener(v->action.run());palette.space(root,b);return b;}
 private void refreshHistory(){
  IglaApp app=(IglaApp)getApplication();Profile active=app.active>=0&&app.active<app.profiles.size()?app.profiles.get(app.active):null;
  if(active!=null&&active==priorProfile&&!results.isEmpty()){report.setText(android.text.TextUtils.join("\n\n────────────\n\n",results.values()));copy.setEnabled(true);}
  else{report.setText("Результатов для этого сервера пока нет");copy.setEnabled(false);}
 }
 private void consent(){
  new AlertDialog.Builder(this).setTitle("UDP-диагностика").setMessage("Будут отправлены небольшие STUN-запросы через текущий VPN на Cloudflare и Google, включая TURN/QUIC UDP/443 и TCP/TLS с проверкой сертификатов. Сервисы увидят внешний адрес выхода VPN. IP-адреса и пароли не включаются в отчёт. Тест не проверяет звонок Telegram напрямую.").setNegativeButton("Отмена",null).setPositiveButton("Запустить",(d,w)->start()).show();
 }
 private void start(){
  final UdpCallProbe job;try{job=new UdpCallProbe(this);}catch(Exception e){report.setText(e.getMessage()==null?"VPN недоступен":e.getMessage());copy.setEnabled(false);return;}
  probe=job;int token=++generation;run.setText("Отменить тест");copy.setEnabled(false);report.setText("Проверяется "+job.engine()+" · STUN, UDP и TCP/TLS…");
  new Thread(()->{
   String text;boolean ok;try{text=job.run();ok=true;}catch(Exception e){text="Тест прерван: VPN изменился или недоступен ("+e.getClass().getSimpleName()+")";ok=false;}
   final String output=text;final boolean complete=ok;runOnUiThread(()->{
    if(destroyed||token!=generation)return;probe=null;run.setText("Запустить UDP / TCP-тест");
    if(complete){if(priorProfile!=job.profile()){results.clear();priorProfile=job.profile();}results.put(job.engine(),output);refreshHistory();}
    else{report.setText(output);copy.setEnabled(true);}
   });
  },"igla-udp-call-test").start();
 }
 private void stop(){generation++;UdpCallProbe p=probe;probe=null;if(p!=null)p.cancel();run.setText("Запустить UDP / TCP-тест");refreshHistory();}
 @Override protected void onStop(){if(probe!=null)stop();super.onStop();}
 @Override protected void onDestroy(){destroyed=true;if(probe!=null)probe.cancel();super.onDestroy();}
}
