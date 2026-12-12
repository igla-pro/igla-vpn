package pro.igla.vpn;
import android.app.Activity;
import android.os.Bundle;
import android.widget.*;
import android.graphics.Color;
public class MainActivity extends Activity {
 @Override public void onCreate(Bundle state){
 super.onCreate(state);
 LinearLayout root=new LinearLayout(this);root.setOrientation(1);root.setPadding(32,64,32,32);root.setBackgroundColor(Color.rgb(16,20,30));
 TextView title=new TextView(this);title.setText("igLA VPN • 0.1");title.setTextSize(28);root.addView(title);
 EditText input=new EditText(this);input.setHint("Paste connection profile");input.setInputType(1|524288);root.addView(input);
 Button parse=new Button(this);parse.setText("Import profile");root.addView(parse);
 TextView status=new TextView(this);status.setText("Tunnel engine not integrated");root.addView(status);
 parse.setOnClickListener(v->{try{Profile p=Profile.parse(input.getText().toString());status.setText("Recognized: "+p.protocol+" — connection unavailable in this build");}catch(IllegalArgumentException e){status.setText("Invalid or unsupported profile");}});
 setContentView(root);
 }
}