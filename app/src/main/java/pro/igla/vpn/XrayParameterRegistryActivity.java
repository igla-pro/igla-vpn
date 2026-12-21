package pro.igla.vpn;

import android.app.Activity;
import android.os.Bundle;
import android.widget.*;
import android.view.ViewGroup;
import android.content.*;

public final class XrayParameterRegistryActivity extends Activity {
    private TextView report;
    @Override public void onCreate(Bundle state){
        super.onCreate(state);setTitle("Реестр параметров Xray");
        LinearLayout layout=new LinearLayout(this);layout.setOrientation(LinearLayout.VERTICAL);
        int pad=(int)(16*getResources().getDisplayMetrics().density);layout.setPadding(pad,pad,pad,pad);
        Button back=new Button(this);back.setText("Назад");back.setOnClickListener(v->finish());layout.addView(back);
        Button refresh=new Button(this);refresh.setText("Обновить");refresh.setOnClickListener(v->update());layout.addView(refresh);
        Button share=new Button(this);share.setText("Экспорт");share.setOnClickListener(v->startActivity(Intent.createChooser(
            new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT,XrayParameterRegistry.report(this)),"Реестр Xray")));layout.addView(share);
        ScrollView scroll=new ScrollView(this);report=new TextView(this);report.setTextIsSelectable(true);scroll.addView(report);
        layout.addView(scroll,new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,0,1));setContentView(layout);update();
    }
    @Override protected void onResume(){super.onResume();if(report!=null)update();}
    private void update(){report.setText(XrayParameterRegistry.report(this));}
}
