package pro.igla.vpn;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.content.*;
import android.widget.*;

/** The diagnostic task belongs to the isolated process, not to one Activity
 * instance. Rotation does not start a second native controller or lose results. */
public class NativeCapabilityActivity extends Activity {
    private static volatile boolean running;
    private static volatile String snapshot="", phase="";
    private static synchronized void startAudit(Context context){
        if(running)return;
        running=true;snapshot="";phase="Подготовка...";
        Context app=context.getApplicationContext();
        new Thread(()->{
            try{
                snapshot=new NativeCapabilityAudit().run(app,line->{
                    snapshot=NativeCapabilityAudit.snapshot();
                    phase=line;
                });
                phase="Проверка завершена. Смотрите результаты отдельных полей.";
            }catch(Throwable e){
                snapshot+="\nAUDIT_ERROR "+NativeCapabilityAudit.detail(e);
                phase="Проверка прервана";
            }finally{running=false;}
        },"native-audit").start();
    }
    private final Handler handler=new Handler(Looper.getMainLooper());
    private Button start,copy;
    private TextView status,report;
    private String displayed="";
    private final Runnable refresh=new Runnable(){
        @Override public void run(){
            render();
            handler.postDelayed(this,running?350:1000);
        }
    };
    private void render(){
        start.setEnabled(!running);copy.setEnabled(!snapshot.isEmpty());
        status.setText(phase);
        if(running){
            if(!displayed.isEmpty()){report.setText("");displayed="";}
        }else if(!snapshot.equals(displayed)){
            report.setText(snapshot);displayed=snapshot;
        }
    }
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        LinearLayout root=new LinearLayout(this);root.setOrientation(1);root.setPadding(24,24,24,24);
        TextView intro=new TextView(this);
        intro.setText("Расширенная проверка параметров обоих ядер: импорт URI, валидные и неверные типы JSON, контроль неизвестных полей. Без подключения к VPN и проверки трафика. Перед запуском отключите VPN.");
        root.addView(intro);
        LinearLayout row=new LinearLayout(this);
        start=new Button(this);start.setText("Запустить тесты");row.addView(start,new LinearLayout.LayoutParams(0,-2,1));
        copy=new Button(this);copy.setText("Копировать отчёт");row.addView(copy,new LinearLayout.LayoutParams(0,-2,1));
        root.addView(row);
        status=new TextView(this);root.addView(status);
        ScrollView scroll=new ScrollView(this);report=new TextView(this);report.setTextIsSelectable(true);scroll.addView(report);
        root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));setContentView(root);
        copy.setOnClickListener(v->{
            String text=snapshot;
            if(!text.isEmpty())((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE))
                .setPrimaryClip(ClipData.newPlainText("igLA audit",text));
        });
        start.setOnClickListener(v->{startAudit(this);render();});
        render();
    }
    @Override protected void onResume(){super.onResume();handler.removeCallbacks(refresh);handler.post(refresh);}
    @Override protected void onPause(){handler.removeCallbacks(refresh);super.onPause();}
}
