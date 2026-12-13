package pro.igla.vpn;

import android.app.Activity;
import android.content.Intent;
import android.os.SystemClock;
import android.util.Log;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.util.concurrent.atomic.AtomicBoolean;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class DualEngineRuntimeTest {
    @Test public void bothEnginesAndSingBoxProxyScan() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        assertTrue(BuildConfig.DUAL_ENGINE);
        assertTrue(app.engines.available(EngineManager.XRAY));
        assertTrue(app.engines.available(EngineManager.SING));
        assertTrue(app.engines.available(EngineManager.AUTO));
        Profile fixture=Profile.parse("ss://aes-256-gcm:igla-qa-fixture@10.0.2.2:18388#QA-Sing");
        ins.runOnMainSync(()->{
            app.engines.mode(EngineManager.SING);
            assertEquals(1,app.engines.candidates(fixture).size());
            assertEquals(EngineManager.SING,app.engines.candidates(fixture).get(0).engine.name());
            app.engines.mode(EngineManager.XRAY);
            assertEquals(EngineManager.XRAY,app.engines.candidates(fixture).get(0).engine.name());
            app.engines.mode(EngineManager.AUTO);
            assertEquals(2,app.engines.candidates(fixture).size());
            app.engines.mode(EngineManager.SING);
        });
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try {
            ins.runOnMainSync(()->{
                if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                app.importServers(fixture.raw);
            });
            await(ins,()->app.state==IglaApp.State.IDLE && app.profiles.size()==1,15000,"sing import");
            ins.runOnMainSync(()->{
                app.update(IglaApp.State.SCANNING,"QA sing-box no TUN");
                activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.SCAN)
                    .putExtra("minimum",0.1).putExtra("maximum_ping",60000L).putExtra("scan_tun",false));
            });
            await(ins,()->{
                android.net.ConnectivityManager cm=app.getSystemService(android.net.ConnectivityManager.class);
                android.net.Network n=cm.getActiveNetwork();
                android.net.NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
                assertTrue(caps==null||!caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN));
                return app.state==IglaApp.State.IDLE && app.verifiedCount()==1;
            },90000,"sing-box proxy scan");
            ins.runOnMainSync(()->assertEquals(fixture.raw,app.exportProfiles(true).trim()));
            Log.i("DualQA","both engines loaded; sing-box proxy scan and verified export PASS");
        } finally {
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)
                    activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }
    private static void await(android.app.Instrumentation ins,java.util.function.BooleanSupplier ready,long timeout,String label) {
        long end=SystemClock.elapsedRealtime()+timeout;
        while(SystemClock.elapsedRealtime()<end) {
            AtomicBoolean ok=new AtomicBoolean();
            ins.runOnMainSync(()->ok.set(ready.getAsBoolean()));
            if(ok.get()) { Log.i("DualQA",label+" PASS"); return; }
            SystemClock.sleep(200);
        }
        fail(label+" did not complete");
    }
}
