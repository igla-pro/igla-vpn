package pro.igla.vpn;
import android.app.*;
import android.content.*;
import android.graphics.Bitmap;
import android.view.*;
import android.widget.*;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;
import java.io.*;
import java.util.*;
/** UI-only smoke: no VPN consent, no sockets, no real subscriptions. */
@RunWith(AndroidJUnit4.class)
public class IglaDesignSmokeTest {
 private static View tagged(MainActivity a,String tag){View v=a.getWindow().getDecorView().findViewWithTag(tag);assertNotNull(tag,v);return v;}
 private static void page(MainActivity a,int i){
  String[] tags={"screen-home","screen-servers","screen-settings"};
  for(int j=0;j<3;j++)assertEquals(tags[j],i==j,tagged(a,tags[j]).isShown());
 }
 private static void shot(String name)throws Exception{
  Instrumentation ins=InstrumentationRegistry.getInstrumentation();ins.waitForIdleSync();android.os.SystemClock.sleep(300);
  Bitmap b=ins.getUiAutomation().takeScreenshot();assertNotNull(b);
  File dir=ins.getTargetContext().getExternalFilesDir("design-qa");assertNotNull(dir);assertTrue(dir.isDirectory()||dir.mkdirs());
  try(FileOutputStream out=new FileOutputStream(new File(dir,name+".png"))){assertTrue(b.compress(Bitmap.CompressFormat.PNG,100,out));}finally{b.recycle();}
 }
 @Test public void screensAndTheme()throws Exception{
  Context c=InstrumentationRegistry.getInstrumentation().getTargetContext();IglaUi.save(c,false);
  try(ActivityScenario<MainActivity> s=ActivityScenario.launch(MainActivity.class)){
   s.onActivity(a->{
    IglaApp app=(IglaApp)a.getApplication();
    Profile fixture=Profile.parse("vless://123e4567-e89b-12d3-a456-426614174000@192.0.2.99:443?encryption=none&security=tls&sni=example.com&type=tcp#Example%20EU");
    assertNotNull(fixture);app.profiles=Collections.singletonList(fixture);app.selected=0;app.refresh();
    page(a,0);assertTrue(tagged(a,"vpn-power").isShown());assertTrue(tagged(a,"home-theme-toggle").isShown());assertNotNull(((Button)tagged(a,"vpn-power")).getCompoundDrawables()[1]);assertEquals("Подключить",((Button)tagged(a,"vpn-power")).getText().toString());assertTrue(tagged(a,"gateway-sharing").isShown());
   });shot("01-home-dark");
   s.onActivity(a->{tagged(a,"nav-servers").performClick();page(a,1);assertEquals("Серверы",((Button)tagged(a,"nav-servers")).getText().toString());assertTrue(tagged(a,"subscriptions-menu").isShown());assertTrue(tagged(a,"server-engine-choice").isShown());assertTrue(tagged(a,"server-protocol-choice").isShown());assertNull(a.getWindow().getDecorView().findViewWithTag("auto-connect"));assertFalse(tagged(a,"vpn-power").isShown());});shot("02-servers-dark");
   s.onActivity(a->{tagged(a,"nav-settings").performClick();page(a,2);});shot("03-settings-dark");
   final Dialog[] dialog={null};
   s.onActivity(a->{dialog[0]=a.showSettings(1);assertNotNull(dialog[0]);assertTrue(dialog[0].isShowing());assertNotNull(dialog[0].getWindow().getDecorView().findViewWithTag("settings-save"));assertNotNull(dialog[0].getWindow().getDecorView().findViewWithTag("settings-cancel"));});
   shot("04-transport-dark");s.onActivity(a->dialog[0].dismiss());
   IglaUi.save(c,true);s.recreate();s.onActivity(a->{page(a,2);assertTrue(IglaUi.load(a).light);tagged(a,"nav-home").performClick();page(a,0);});shot("05-home-light");
   s.onActivity(a->{tagged(a,"nav-servers").performClick();page(a,1);});shot("06-servers-light");
   s.onActivity(a->{tagged(a,"nav-settings").performClick();page(a,2);});shot("07-settings-light");
  }finally{IglaUi.save(c,false);}
 }
}
