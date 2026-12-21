package pro.igla.vpn;
import android.app.Activity;
import android.os.Bundle;
import android.content.*;
import android.widget.*;
import android.view.*;
public class NativeCapabilityActivity extends Activity {
 private boolean running;
 @Override public void onCreate(Bundle state){
 super.onCreate(state);
 LinearLayout root=new LinearLayout(this);root.setOrientation(1);root.setPadding(24,24,24,24);
 TextView intro=new TextView(this);intro.setText("Проверка ядер: локальные конфигурации, без проверки трафика. Перед запуском отключите VPN.");
 root.addView(intro);
 Button start=new Button(this);start.setText("Запустить тесты");root.addView(start);
 Button copy=new Button(this);copy.setText("Копировать отчёт");root.addView(copy);
 ScrollView scroll=new ScrollView(this);TextView report=new TextView(this);report.setTextIsSelectable(true);scroll.addView(report);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));setContentView(root);
 copy.setOnClickListener(v->((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("igLA audit",report.getText())));
 start.setOnClickListener(v->{if(running)return;running=true;start.setEnabled(false);report.setText("Проверка...");new Thread(()->{String result=new NativeCapabilityAudit().run(this);runOnUiThread(()->{running=false;start.setEnabled(true);report.setText(result);});},"native-audit").start();});
 }
}