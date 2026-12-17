package pro.igla.vpn;
import android.app.*;
import android.content.*;
import android.os.*;
import android.widget.*;
import android.view.*;
import java.util.*;
/** User-triggered test only. Per-profile engine comparison stays in process memory. */
public final class UdpCallTestActivity extends Activity {
 private IglaUi palette;private TextView report,heading;private Button run,copy;private volatile UdpCallProbe probe;private int generation;private boolean destroyed;
 private static Profile priorProfile;private static final LinkedHashMap<String,String> results=new LinkedHashMap<>();
 @Override protected void onCreate(Bundle saved){
  palette=IglaUi.load(this);setTheme(palette.theme());super.onCreate(saved);palette.bars(this);
  ScrollView sc=new ScrollView(this);sc.setBackgroundColor(palette.bg);LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(16),dp(16),dp(16),dp(20));sc.addView(root);setContentView(sc);
  root.setOnApplyWindowInsetsListener((v,insets)->{v.setPadding(dp(16)+insets.getSystemWindowInsetLeft(),dp(16)+insets.getSystemWindowInsetTop(),dp(16)+insets.getSystemWindowInsetRight(),dp(20)+insets.getSystemWindowInsetBottom());return insets;});
  heading=label("UDP / звонки",25);palette.space(root,heading);
  TextView info=label("Проверка новых UDP-сокетов, STUN, IPv4/IPv6 и изменения отображения адресов. Используется только текущий VPN. Для сравнения выполните тест на одном сервере через Xray и sing-box.",15);info.setTextColor(palette.muted);palette.space(root,info);
  run=button(root,"Запустить UDP-тест",true,()->{if(probe!=null){stop();return;}consent();});
  report=label("Результатов пока нет",14);report.setTextIsSelectable(true);report.setPadding(dp(14),dp(12),dp(14),dp(12));report.setBackground(palette.shape(this,palette.panel,16,true));palette.space(root,report);
  copy=button(root,"Копировать отчёт",false,()->{android.content.ClipboardManager cm=getSystemService(android.content.ClipboardManager.class);if(cm!=null)cm.setPrimaryClip(ClipData.newPlainText("igLA UDP",report.getText()));});button(root,"Назад",false,this::finish);
  refreshHistory();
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
  new AlertDialog.Builder(this).setTitle("UDP-диагностика").setMessage("Будут отправлены небольшие STUN-запросы через текущий VPN на Cloudflare и Google. Сервисы увидят внешний адрес выхода VPN. IP-адреса и пароли не включаются в отчёт. Тест не проверяет звонок Telegram напрямую.").setNegativeButton("Отмена",null).setPositiveButton("Запустить",(d,w)->start()).show();
 }
 private void start(){
  final UdpCallProbe job;try{job=new UdpCallProbe(this);}catch(Exception e){report.setText(e.getMessage()==null?"VPN недоступен":e.getMessage());copy.setEnabled(false);return;}
  probe=job;int token=++generation;run.setText("Отменить тест");copy.setEnabled(false);report.setText("Проверяется "+job.engine()+" · STUN, новые UDP-сессии…");
  new Thread(()->{
   String text;boolean ok;try{text=job.run();ok=true;}catch(Exception e){text="Тест прерван: VPN изменился или недоступен ("+e.getClass().getSimpleName()+")";ok=false;}
   final String output=text;final boolean complete=ok;runOnUiThread(()->{
    if(destroyed||token!=generation)return;probe=null;run.setText("Запустить UDP-тест");
    if(complete){if(priorProfile!=job.profile()){results.clear();priorProfile=job.profile();}results.put(job.engine(),output);refreshHistory();}
    else{report.setText(output);copy.setEnabled(true);}
   });
  },"igla-udp-call-test").start();
 }
 private void stop(){generation++;UdpCallProbe p=probe;probe=null;if(p!=null)p.cancel();run.setText("Запустить UDP-тест");refreshHistory();}
 @Override protected void onStop(){if(probe!=null)stop();super.onStop();}
 @Override protected void onDestroy(){destroyed=true;if(probe!=null)probe.cancel();super.onDestroy();}
}
