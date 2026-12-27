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
public class XrayTunSpeedTest {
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
    private String externalProbe() throws Exception {
        String token="run"+SystemClock.elapsedRealtime();
        shell("am start -n pro.igla.qaprobe/.ProbeActivity --es token "+token);
        long start=SystemClock.elapsedRealtime();
        while(SystemClock.elapsedRealtime()-start<65000) {
            String result=shell("run-as pro.igla.qaprobe cat files/"+token+".txt");
            if(result.contains("TUN_TIMEOUT ")) {
                for(String line:result.split("\n")) Log.i("XrayRuntime",line);
                return result;
            }
            SystemClock.sleep(500);
        }
        return "FAIL external probe deadline";
    }
    private String externalTlsProbe(boolean timeout)throws Exception {
        String token="tls"+SystemClock.elapsedRealtime();
        shell("am start -n pro.igla.qaprobe/.ProbeActivity --es token "+token+" --es mode "+(timeout?"tls_timeout":"tls_speed"));
        long start=SystemClock.elapsedRealtime();
        while(SystemClock.elapsedRealtime()-start<25000){
            String result=shell("run-as pro.igla.qaprobe cat files/"+token+".txt").trim();
            if(result.startsWith("TLS_TUN_")||result.startsWith("FAIL ")){
                Log.i("XrayRuntime",result);
                return result;
            }
            SystemClock.sleep(500);
        }
        return "FAIL external TLS probe deadline";
    }
    private String report() {
        AtomicReference<String> value=new AtomicReference<>();
        main(()->value.set(app.report));
        return value.get();
    }
    @Test public void tunSpeedAndIndependentProbe() throws Exception {
        assertFalse(BuildConfig.DUAL_ENGINE);
        app=(IglaApp)ins.getTargetContext().getApplicationContext();
        assertEquals(1,EngineProvider.create(app).size());
        assertEquals("Xray",EngineProvider.create(app).get(0).name());
        activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        java.util.List<String> errors=new java.util.ArrayList<>();
        try {
            assertNull("VPN consent",VpnService.prepare(app));
            try {
                new TunTraffic(app,()->false).download(TunTraffic.AUTO_BYTES);
                fail("must reject speed test without VPN");
            } catch(java.io.IOException expected) {
                assertTrue("no VPN error: "+expected,expected.getMessage().contains("TUN default network"));
            }
            main(()->app.importServers("socks://10.0.2.2:1081#QA-A\nsocks://10.0.2.2:1082#QA-B"));
            await("import",10000,()->app.state==IglaApp.State.IDLE && app.profiles.size()==2);
            main(()->{app.update(IglaApp.State.STARTING,"QA connect");action(TunnelService.CONNECT);});
            await("connect A",45000,()->app.state==IglaApp.State.ACTIVE && app.active==0);
            // Collect TUN evidence first, regardless of the automatic speed outcome.
            String evidence=externalProbe();
            for(String key:new String[]{"IPv4 PASS","IPv6 PASS","TUN_TIMEOUT PASS"})
                if(!evidence.contains(key)) errors.add(key+" missing: "+evidence);
            assertEquals("TLS_TUN_SPEED PASS",externalTlsProbe(false));
            main(()->{ if(!activity.isFinishing()) activity.getWindow().getDecorView().requestFocus(); });
            try {
                await("automatic speed settled",22000,()->!app.speedChecking && app.report.startsWith("Xray · прокси · загрузка"));
                Log.i("XrayRuntime","PROXY_SPEED_AUTO "+report());
                main(()->{app.select(1); action(TunnelService.SPEED);});
                await("wrong selected server rejected",2000,()->!app.speedChecking && app.active==0
                        && app.report.contains("Сначала переключитесь"));
                main(()->{app.select(0); app.report=""; action(TunnelService.SPEED);});
                await("manual speed settled",20000,()->!app.speedChecking && !app.report.isEmpty());
                String value=report();
                Log.i("XrayRuntime","PROXY_SPEED_MANUAL "+value);
                if(!value.startsWith("Xray · прокси · загрузка") || !value.contains("Мбит/с") || !value.endsWith("#1")) errors.add("PROXY_SPEED_MANUAL "+value);
            } catch(AssertionError e) { errors.add(e.toString()); }
            try {
                switchTo(1);
                await("connect B",45000,()->app.state==IglaApp.State.ACTIVE && app.active==1);
                await("TUN speed timeout settled",25000,()->!app.speedChecking && !app.report.isEmpty());
                String value=report();
                Log.i("XrayRuntime","PROXY_SPEED_TIMEOUT "+value);
                assertEquals("TLS_TUN_TIMEOUT PASS",externalTlsProbe(true));
                if(!value.contains("тайм-аут") || !value.endsWith("#2")) errors.add("TUN_SPEED_TIMEOUT "+value);
                main(()->{app.report="";action(TunnelService.SPEED);});
                await("manual speed running",3000,()->app.speedChecking);
                main(()->action(TunnelService.CANCEL_SPEED));
                await("cancel speed leaves VPN active",5000,()->!app.speedChecking && app.state==IglaApp.State.ACTIVE && app.active==1 && app.report.contains("Замер отменён"));
                switchTo(0);
                await("recovery",45000,()->app.state==IglaApp.State.ACTIVE && app.active==0);
                await("recovery speed settled",20000,()->!app.speedChecking && !app.report.isEmpty());
                Log.i("XrayRuntime","PROXY_SPEED_RECOVERY "+report());
                if(!report().startsWith("Xray · прокси · загрузка")) errors.add("PROXY_SPEED_RECOVERY "+report());
            } catch(AssertionError e) { errors.add(e.toString()); }
            assertTrue(errors.toString(),errors.isEmpty());
        } finally {
            main(()->{if(app.state!=IglaApp.State.IDLE) action(TunnelService.DISCONNECT);});
            await("disconnect",20000,()->app.state==IglaApp.State.IDLE);
            main(()->activity.finish());
        }
    }
}
