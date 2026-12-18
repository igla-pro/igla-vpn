package pro.igla.vpn;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.view.View;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

/** Render the real native button in both themes and connection phases; no VPN is started. */
@RunWith(AndroidJUnit4.class)
public class PowerButtonRenderTest {
    @Test public void nativePowerVisibleInBothThemes() {
        Context context=InstrumentationRegistry.getInstrumentation().getTargetContext();
        String old=IglaUi.mode(context);
        try {
            for(String mode:new String[]{"light","dark"}){
                IglaUi.saveMode(context,mode);
                try(ActivityScenario<MainActivity> s=ActivityScenario.launch(MainActivity.class)){
                    InstrumentationRegistry.getInstrumentation().waitForIdleSync();
                    s.onActivity(a->{
                        View root=a.getWindow().getDecorView();
                        VpnPowerButton b=(VpnPowerButton)root.findViewWithTag("vpn-power");
                        assertNotNull(b);assertTrue(b.isShown());
                        assertTrue(b.getWidth()>0&&b.getHeight()>0);
                        assertNotNull(b.getCompoundDrawables()[1]);
                        for(PowerMotionPolicy.Phase phase:new PowerMotionPolicy.Phase[]{PowerMotionPolicy.Phase.OFF,PowerMotionPolicy.Phase.ON}){
                            b.setPhase(phase);b.setEnabled(true);b.setAlpha(1f);
                            assertNotNull("Native button background must not disappear",b.getBackground());
                            assertEquals(PowerMotionPolicy.label(phase),b.getText().toString());
                            Bitmap bm=Bitmap.createBitmap(b.getWidth(),b.getHeight(),Bitmap.Config.ARGB_8888);
                            try {
                                b.draw(new Canvas(bm));
                                int painted=0,total=0;
                                for(int y=bm.getHeight()/3;y<bm.getHeight()*2/3;y+=3)
                                    for(int x=bm.getWidth()/3;x<bm.getWidth()*2/3;x+=3){
                                        int p=bm.getPixel(x,y);total++;
                                        if(Color.alpha(p)>220&&Color.blue(p)>100&&Color.blue(p)-Color.red(p)>45)painted++;
                                    }
                                assertTrue("Power control has no visible blue fill in "+mode+" "+phase,painted>total/2);
                            } finally {bm.recycle();}
                        }
                        assertNull(root.findViewWithTag("home-vpn-stop"));
                        View scan=root.findViewWithTag("server-scan"),stop=root.findViewWithTag("server-vpn-stop");
                        assertNotNull(scan);assertNotNull(stop);assertSame(scan.getParent(),stop.getParent());
                        assertEquals("server-action-row",((View)scan.getParent()).getTag());
                        assertEquals("Сервера",((android.widget.Button)root.findViewWithTag("nav-servers")).getText().toString());
                    });
                }
            }
        } finally {IglaUi.saveMode(context,old);}
    }
}
