package pro.igla.vpn;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.content.*;
import android.widget.*;
import android.view.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

/** Separate process (:native_audit), no access to user profiles or VPN controls. */
public class NativeCapabilityActivity extends Activity {
    private static final int SAVE=714;
    private static final AtomicBoolean RUNNING=new AtomicBoolean(), STOP=new AtomicBoolean();
    private static final Object LOCK=new Object();
    private static final StringBuilder REPORT=new StringBuilder();
    private static volatile String status="Готово к запуску";
    private static volatile long lines;
    private static volatile boolean restored;
    private final Handler ui=new Handler(Looper.getMainLooper());
    private TextView report, progress;
    private ProgressBar bar;
    private Button start,stop,copy,save;
    private long rendered=-1;
    private File reportFile;

    private final Runnable refresh=new Runnable(){
        @Override public void run(){
            boolean running=RUNNING.get();
            start.setEnabled(!running); stop.setEnabled(running&&!STOP.get());
            copy.setEnabled(!running&&lines>0);save.setEnabled(!running&&lines>0);
            bar.setVisibility(running?View.VISIBLE:View.GONE);
            progress.setText(status+" · строк: "+lines);
            if(rendered!=lines){
                synchronized(LOCK){
                    int from=Math.max(0,REPORT.length()-24000);
                    report.setText((from>0?"… последние строки; экспорт содержит полный отчёт …\n":"")+REPORT.substring(from));
                }
                rendered=lines;
            }
            ui.postDelayed(this,400);
        }
    };
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        reportFile=new File(getNoBackupFilesDir(),"native-capability-last.txt");
        restore();
        LinearLayout root=new LinearLayout(this);root.setOrientation(1);
        int pad=(int)(16*getResources().getDisplayMetrics().density); root.setPadding(pad,pad,pad,pad);
        TextView intro=new TextView(this);
        intro.setText("Расширенный аудит Xray / sing-box. Проверяются конфигурации и отдельные поля; трафик не проверяется. Отключите VPN перед запуском. Тест может занять много времени.");
        root.addView(intro);
        start=new Button(this);start.setText("Запустить полный аудит");root.addView(start);
        stop=new Button(this);stop.setText("Стоп после текущей проверки");root.addView(stop);
        bar=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);bar.setIndeterminate(true); root.addView(bar);
        progress=new TextView(this);root.addView(progress);
        LinearLayout actions=new LinearLayout(this);
        copy=new Button(this);copy.setText("Копировать");
        save=new Button(this);save.setText("Сохранить TXT");
        actions.addView(copy,new LinearLayout.LayoutParams(0,-2,1));
        actions.addView(save,new LinearLayout.LayoutParams(0,-2,1));root.addView(actions);
        ScrollView scroll=new ScrollView(this);report=new TextView(this);report.setTextIsSelectable(true);
        report.setTypeface(android.graphics.Typeface.MONOSPACE);report.setTextSize(12);scroll.addView(report);
        root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));setContentView(root);
        start.setOnClickListener(v->startAudit());
        stop.setOnClickListener(v->{STOP.set(true);status="Ожидание завершения текущего теста";});
        copy.setOnClickListener(v->{
            String text=snapshot();
            if(text.length()>180000){Toast.makeText(this,"Отчёт большой — используйте Сохранить TXT",Toast.LENGTH_LONG).show();return;}
            ((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("igLA native audit",text));
        });
        save.setOnClickListener(v->{
            Intent intent=new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("text/plain")
                .addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"igla-native-audit.txt");
            startActivityForResult(intent,SAVE);
        });
    }
    private void restore(){
        synchronized(LOCK){
            if(restored)return; restored=true;
            if(!reportFile.isFile())return;
            try(BufferedReader in=new BufferedReader(new InputStreamReader(new FileInputStream(reportFile),StandardCharsets.UTF_8))){
                String line;while((line=in.readLine())!=null){REPORT.append(line).append('\n');lines++;}
                status=REPORT.toString().contains("AUDIT_FINISHED")?"Предыдущий отчёт":
                    "Предыдущий неполный отчёт (остальное NOT_RUN)";
            }catch(IOException e){status="Не удалось прочитать предыдущий отчёт";}
        }
    }
    private static String snapshot(){synchronized(LOCK){return REPORT.toString();}}
    private void startAudit(){
        if(!RUNNING.compareAndSet(false,true))return;
        STOP.set(false);synchronized(LOCK){REPORT.setLength(0);lines=0;}
        rendered=-1; status="Подготовка...";
        Context context=getApplicationContext();File file=reportFile;
        new Thread(()->{
            BufferedWriter out=null;
            try{out=new BufferedWriter(new OutputStreamWriter(new FileOutputStream(file,false),StandardCharsets.UTF_8));}
            catch(IOException e){status="Не удалось открыть файл отчёта";}
            final BufferedWriter writer=out;
            try{
                String result=new NativeCapabilityAudit().run(context,line->{
                    synchronized(LOCK){REPORT.append(line).append('\n');lines++;}
                    if(!STOP.get()&&(line.contains("PROGRESS")||line.contains("AUDIT_")))status=line;
                    if(writer!=null)try{writer.write(line);writer.newLine();writer.flush();}catch(IOException ignored){}
                },STOP::get);
                status=result.contains("AUDIT_CANCELLED")?"Остановлено · непроверенные NOT_RUN":result.contains("AUDIT_INCOMPLETE")?"Аудит неполный · ядро или тест недоступны":"Аудит завершён · смотрите статусы";
            }catch(Throwable e){
                synchronized(LOCK){REPORT.append("PROCESS_ERROR ").append(e.getClass().getSimpleName()).append('\n');lines++;}
                status="Ошибка аудита · отчёт неполный";
            }finally{
                if(writer!=null)try{writer.close();}catch(IOException ignored){}
                RUNNING.set(false);
            }
        },"igla-native-audit").start();
    }
    @Override protected void onResume(){super.onResume();ui.removeCallbacks(refresh);ui.post(refresh);}
    @Override protected void onPause(){ui.removeCallbacks(refresh);super.onPause();}
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request!=SAVE||result!=RESULT_OK||data==null||data.getData()==null)return;
        String text=snapshot();
        try(OutputStream out=getContentResolver().openOutputStream(data.getData(),"wt")){
            if(out==null)throw new IOException("No output");
            out.write(text.getBytes(StandardCharsets.UTF_8));
            Toast.makeText(this,"Отчёт сохранён",Toast.LENGTH_SHORT).show();
        }catch(IOException e){Toast.makeText(this,"Не удалось сохранить отчёт",Toast.LENGTH_LONG).show();}
    }
}
