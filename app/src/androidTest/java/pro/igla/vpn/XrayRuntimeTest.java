package pro.igla.vpn;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class XrayRuntimeTest {
    private final Instrumentation ins = InstrumentationRegistry.getInstrumentation();
    private IglaApp app;
    private Activity activity;
    private void main(Runnable r) { ins.runOnMainSync(r); }
    private void await(String stage, long maxMs, BooleanSupplier ready) {
        long start = SystemClock.elapsedRealtime();
        while (SystemClock.elapsedRealtime()-start < maxMs) {
            AtomicReference<Boolean> result = new AtomicReference<>(false);
            main(() -> result.set(ready.getAsBoolean()));
            if (result.get()) {
                Log.i("XrayRuntime",stage+" ms="+(SystemClock.elapsedRealtime()-start));
                return;
            }
            SystemClock.sleep(200);
        }
        AtomicReference<String> state = new AtomicReference<>();
        main(() -> state.set(app.state+" "+app.detail+" "+app.report));
        fail(stage+": "+state.get());
    }
    private void action(String action) {
        Intent intent = new Intent(activity,TunnelService.class).setAction(action);
        if (TunnelService.CONNECT.equals(action)) activity.startForegroundService(intent);
        else activity.startService(intent);
    }
    private View button(View view,String label) {
        if (view instanceof TextView && label.contentEquals(((TextView)view).getText())) return view;
        if (view instanceof ViewGroup) {
            ViewGroup group=(ViewGroup)view;
            for(int i=0;i<group.getChildCount();i++) {
                View found=button(group.getChildAt(i),label);
                if(found!=null) return found;
            }
        }
        return null;
    }
    private void speed() {
        main(() -> {
            View v=button(activity.getWindow().getDecorView(),"Проверить скорость");
            assertNotNull("speed button",v);
            assertTrue("speed button enabled",v.isEnabled());
            assertTrue("speed click",v.performClick());
        });
    }
    private void switchTo(int index) {
        main(() -> {
            app.select(index);
            app.update(IglaApp.State.SWITCHING,"QA switch");
            action(TunnelService.SWITCH);
        });
    }
    private String shell(String command) throws Exception {
        try (InputStream in = new ParcelFileDescriptor.AutoCloseInputStream(ins.getUiAutomation().executeShellCommand(command));
             ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            byte[] b=new byte[4096]; int n;
            while((n=in.read(b))!=-1) bytes.write(b,0,n);
            return bytes.toString("UTF-8");
        }
    }
    private void tun(String address, String family) throws Exception {
        String response=shell("sh -c 'printf \"GET / HTTP/1.0\\r\\n\\r\\n\" | toybox nc -w 8 "+address+" 80'");
        assertTrue(family+" independent shell UID TUN marker: "+response,response.contains("XRAY-QA-MARKER"));
        Log.i("XrayRuntime",family+" independent UID marker passed");
    }
    @Test public void xrayConnectSpeedSwitchTimeoutAndStop() throws Exception {
        assertFalse("dual engine build forbidden",BuildConfig.DUAL_ENGINE);
        app=(IglaApp)ins.getTargetContext().getApplicationContext();
        assertEquals(1,EngineProvider.create(app).size());
        assertEquals("Xray",EngineProvider.create(app).get(0).name());
        Intent launch=new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        activity=ins.startActivitySync(launch);
        try {
            assertNull("VPN consent appop not granted",VpnService.prepare(app));
            main(() -> app.importServers("socks://10.0.2.2:1081#QA-A\nsocks://10.0.2.2:1082#QA-B"));
            await("import",10000,()->app.state==IglaApp.State.IDLE && app.profiles.size()==2);
            main(() -> { app.update(IglaApp.State.STARTING,"QA connect"); action(TunnelService.CONNECT); });
            await("connect A",45000,()->app.state==IglaApp.State.ACTIVE && app.active==0 && "Xray".equals(app.activeEngine));
            await("initial speed finished",20000,()->!app.speedChecking);
            speed();
            await("manual speed success",20000,()->!app.speedChecking && app.report.startsWith("Xray · ядро · загрузка") && app.report.contains("Мбит/с"));
            tun("198.51.100.42","IPv4");
            tun("2001:db8::42","IPv6");
            switchTo(1);
            await("switch B",45000,()->app.state==IglaApp.State.ACTIVE && app.active==1);
            await("initial timeout",20000,()->!app.speedChecking && app.report.startsWith("Скорость не измерена"));
            speed();
            await("manual timeout without disconnect",20000,()->!app.speedChecking && app.state==IglaApp.State.ACTIVE && app.report.contains("тайм-аут"));
            switchTo(0);
            await("recover A",45000,()->app.state==IglaApp.State.ACTIVE && app.active==0);
            await("recovered speed",20000,()->!app.speedChecking && app.report.startsWith("Xray · ядро · загрузка"));
            main(() -> { app.update(IglaApp.State.STOPPING,"QA disconnect"); action(TunnelService.DISCONNECT); });
            await("disconnect",20000,()->app.state==IglaApp.State.IDLE && app.active==-1);
        } finally {
            main(() -> { if(app.state!=IglaApp.State.IDLE) action(TunnelService.DISCONNECT); activity.finish(); });
        }
    }
}
