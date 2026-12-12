package pro.igla.vpn;
import android.app.Activity;
import android.os.Bundle;
import android.widget.*;
import android.graphics.Color;
import java.util.*;
public class MainActivity extends Activity {
 private final java.util.concurrent.ExecutorService worker=java.util.concurrent.Executors.newSingleThreadExecutor();
 @Override public void onCreate(Bundle state){
 super.onCreate(state);
 LinearLayout root=new LinearLayout(this);root.setOrientation(1);root.setPadding(32,64,32,32);root.setBackgroundColor(Color.rgb(16,20,30));
 TextView title=new TextView(this);title.setText("igLA VPN • 0.3");title.setTextSize(28);root.addView(title);
 EditText input=new EditText(this);input.setHint("HTTPS subscription or profile");input.setInputType(1|524288);root.addView(input);
 Button parse=new Button(this);parse.setText("Import");root.addView(parse);
 TextView status=new TextView(this);status.setText("Tunnel engine not integrated");root.addView(status);
 ListView list=new ListView(this);root.addView(list,new LinearLayout.LayoutParams(-1,0,1));
 parse.setOnClickListener(v->{String value=input.getText().toString().trim();parse.setEnabled(false);status.setText("Loading…");
 worker.execute(()->{try{List<Profile> profiles=value.startsWith("https://")?Subscription.fetch(value):Collections.singletonList(Profile.parse(value));
 ArrayList<String> names=new ArrayList<>();int i=0;for(Profile p:profiles){names.add((++i)+". "+p.protocol.toUpperCase(Locale.ROOT));}
 runOnUiThread(()->{if(isDestroyed())return;list.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_list_item_1,names));status.setText(profiles.size()+" profiles imported. VPN engine unavailable.");parse.setEnabled(true);});
 }catch(Exception e){runOnUiThread(()->{if(isDestroyed())return;status.setText("Import failed: "+diagnostic(e));parse.setEnabled(true);});}});
 });
 setContentView(root);
 }
 private static String diagnostic(Exception e){
 if(e instanceof java.net.UnknownHostException)return "DNS lookup failed";
 if(e instanceof javax.net.ssl.SSLException)return "TLS handshake failed";
 if(e instanceof java.net.SocketTimeoutException)return "Connection timed out";
 if(e instanceof java.net.ConnectException)return "Connection refused or unavailable";
 String m=e.getMessage();
 if(m!=null&&(m.matches("HTTP [0-9]{3}")||java.util.Arrays.asList("Server returned HTML, not a subscription","JSON subscription not supported yet","Unsupported subscription format","No supported profiles","Too many redirects","Insecure redirect rejected","Redirect without Location","Subscription too large","HTTPS required").contains(m)))return m;
 return e.getClass().getSimpleName();
 }
 @Override protected void onDestroy(){worker.shutdownNow();super.onDestroy();}
}