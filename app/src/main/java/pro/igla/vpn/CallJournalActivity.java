package pro.igla.vpn;
import android.app.*;
import android.content.*;
import android.os.*;
import android.view.*;
import android.widget.*;
import java.util.*;
/** Full own-process logcat, held in memory; explicit confirmation before sharing. */
public final class CallJournalActivity extends Activity {
 private IglaUi palette;private TextView content;private Spinner engine,filter;private String rendered="";
 private List<CallLogDiagnostics.Snapshot> snapshots=Collections.emptyList();
 @Override protected void onCreate(Bundle saved){
  palette=IglaUi.load(this);setTheme(palette.theme());super.onCreate(saved);palette.bars(this);
  LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(16),dp(12),dp(16),dp(12));root.setBackgroundColor(palette.bg);setContentView(root);
  root.setOnApplyWindowInsetsListener((v,i)->{v.setPadding(dp(16)+i.getSystemWindowInsetLeft(),dp(12)+i.getSystemWindowInsetTop(),dp(16)+i.getSystemWindowInsetRight(),dp(12)+i.getSystemWindowInsetBottom());return i;});
  TextView title=label("Журнал звонков",24);palette.space(root,title);
  palette.space(root,label("Полный журнал процесса igLA без маскировки. Может содержать IP, домены, UUID и ключи. До 4 наблюдений хранятся в памяти. Не публикуйте секреты.",13));
  snapshots=CallLogDiagnostics.snapshots();String[] engines=new String[snapshots.size()+1];engines[0]="Все наблюдения";for(int j=0;j<snapshots.size();j++)engines[j+1]=(j+1)+" · "+snapshots.get(j).engine+" · "+snapshots.get(j).seconds+" с";
  engine=spinner(engines);filter=spinner(CallLogPolicy.FILTERS);palette.space(root,engine);palette.space(root,filter);
  ScrollView scroll=new ScrollView(this);content=label("",13);content.setTextIsSelectable(false);content.setPadding(dp(12),dp(12),dp(12),dp(12));content.setBackground(palette.shape(this,palette.panel,14,true));scroll.addView(content);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
  AdapterView.OnItemSelectedListener changed=new AdapterView.OnItemSelectedListener(){public void onItemSelected(AdapterView<?> p,View v,int pos,long id){render();}public void onNothingSelected(AdapterView<?> p){}};
  engine.setOnItemSelectedListener(changed);filter.setOnItemSelectedListener(changed);
  Button copy=button("Копировать",()->{
   if(rendered.length()>150000){Toast.makeText(this,"Большой журнал: используйте экспорт TXT",Toast.LENGTH_LONG).show();return;}
   confirmShare(()->{android.content.ClipboardManager cm=getSystemService(android.content.ClipboardManager.class);if(cm!=null){ClipData clip=ClipData.newPlainText("igLA call journal",rendered);android.os.PersistableBundle extras=new android.os.PersistableBundle();extras.putBoolean("android.content.extra.IS_SENSITIVE",true);clip.getDescription().setExtras(extras);cm.setPrimaryClip(clip);}});
  });
  Button export=button("Экспорт",()->confirmShare(()->{Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain").putExtra(Intent.EXTRA_TITLE,"igla-call-journal.txt");try{startActivityForResult(i,41);}catch(RuntimeException e){Toast.makeText(this,"Нет файлового приложения",Toast.LENGTH_SHORT).show();}}));
  LinearLayout actions=new LinearLayout(this);actions.addView(copy,new LinearLayout.LayoutParams(0,-2,1));actions.addView(export,new LinearLayout.LayoutParams(0,-2,1));palette.space(root,actions);
  palette.space(root,button("Очистить журнал",()->new AlertDialog.Builder(this).setTitle("Удалить наблюдения из памяти?").setNegativeButton("Отмена",null).setPositiveButton("Очистить",(d,w)->{CallLogDiagnostics.clear();finish();}).show()));
  palette.space(root,button("Назад",this::finish));render();
 }
 private void confirmShare(Runnable action){new AlertDialog.Builder(this).setTitle("Полный журнал без маскировки").setMessage("Журнал может содержать адреса, UUID, ключи и другие конфиденциальные данные. Проверьте получателя перед отправкой.").setNegativeButton("Отмена",null).setPositiveButton("Продолжить",(d,w)->action.run()).show();}
 private int dp(int n){return palette.dp(this,n);}
 private TextView label(String t,int size){TextView v=new TextView(this);v.setText(t);v.setTextSize(size);v.setTextColor(palette.ink);return v;}
 private Button button(String t,Runnable r){Button b=new Button(this);b.setText(t);palette.action(b,false);b.setOnClickListener(v->r.run());return b;}
 private Spinner spinner(String[] values){Spinner s=new Spinner(this);s.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,values));palette.field(s);return s;}
 private void render(){
  StringBuilder b=new StringBuilder();int e=engine.getSelectedItemPosition(),f=Math.max(0,filter.getSelectedItemPosition());
  for(int j=0;j<snapshots.size();j++)if(e<=0||e==j+1){if(b.length()>0)b.append("\n\n─────────\n\n");b.append(snapshots.get(j).render(f));}
  rendered=b.length()==0?"Нет наблюдений. Запустите наблюдение за звонком в диагностике.":b.toString();content.setText(rendered.length()>100000?rendered.substring(0,100000)+"\n\n[Предпросмотр ограничен. Полный текст доступен через Экспорт TXT.]":rendered);
 }
 @Override protected void onActivityResult(int request,int result,Intent data){
  super.onActivityResult(request,result,data);if(request!=41||result!=RESULT_OK||data==null||data.getData()==null)return;
  final android.net.Uri uri=data.getData();final String snapshot=rendered;
  new Thread(()->{boolean ok=false;try(java.io.OutputStream out=getContentResolver().openOutputStream(uri,"wt")){if(out!=null){out.write(snapshot.getBytes(java.nio.charset.StandardCharsets.UTF_8));ok=true;}}catch(Exception ignored){}final boolean success=ok;runOnUiThread(()->Toast.makeText(this,success?"Журнал сохранён":"Ошибка экспорта",Toast.LENGTH_SHORT).show());},"igla-call-export").start();
 }
}
