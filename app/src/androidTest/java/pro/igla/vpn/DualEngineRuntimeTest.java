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
            validateNativeConfigs();
        } finally {
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)
                    activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }
    private static void validateNativeConfigs() throws Exception {
        String id="bf000d23-0752-40b4-affe-68f7707a9661";
        String key=java.util.Base64.getEncoder().encodeToString(new byte[]{
            1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32});
        String encodedKey=java.net.URLEncoder.encode(key,"UTF-8");
        String realityKey=key.replace('+','-').replace('/','_').replace("=","");
        String vm="{\"add\":\"192.0.2.1\",\"port\":\"443\",\"id\":\""+id+"\",\"aid\":\"0\",\"net\":\"ws\",\"host\":\"example.org\",\"path\":\"/ws\",\"tls\":\"tls\"}";
        String[] links={
            "ss://aes-256-gcm:secret@example.org:8388",
            "vless://"+id+"@192.0.2.1:443?type=ws&security=tls&sni=example.org",
            "vless://"+id+"@192.0.2.1:443?security=reality&pbk="+realityKey+"&sid=01&sni=example.org&flow=xtls-rprx-vision",
            "vmess://"+java.util.Base64.getEncoder().encodeToString(vm.getBytes(java.nio.charset.StandardCharsets.UTF_8)),
            "trojan://secret@192.0.2.1:443?type=grpc&serviceName=qa&sni=example.org",
            "hy2://secret@192.0.2.1:443?obfs=salamander&obfs-password=secret&sni=example.org",
            "tuic://"+id+":secret@192.0.2.1:443?sni=example.org",
            "socks://user:secret@192.0.2.1:1080",
            "wireguard://"+encodedKey+"@192.0.2.1:51820?address=10.10.0.2%2F32&publickey="+encodedKey,
            "ssh://user:secret@192.0.2.1:22?host_key=ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        };
        java.lang.reflect.Method check=Class.forName("io.nekohasekai.libbox.Libbox").getMethod("checkConfig",String.class);
        java.util.List<String> errors=new java.util.ArrayList<>();
        for(int i=0;i<links.length;i++) {
            Profile p=Profile.parse(links[i]);
            try {
                String config=SingBoxConfig.create(p);
                check.invoke(null,config);
                try(XrayScanProxyClose proxy=new XrayScanProxyClose()) {
                    check.invoke(null,proxy.proxy.configureStandalone(config,false));
                }
                Log.i("DualQA","native config "+p.protocol+" #"+i+" PASS");
            } catch(Exception failure) {
                Throwable cause=failure.getCause()==null?failure:failure.getCause();
                String error=p.protocol+" #"+i+" "+Checks.reason(cause);
                errors.add(error);
                Log.e("DualQA","native config "+error);
            }
        }
        assertTrue("native config failures "+errors,errors.isEmpty());
    }
    private static final class XrayScanProxyClose implements AutoCloseable {
        final XrayScanProxy proxy;
        XrayScanProxyClose() throws Exception {proxy=new XrayScanProxy();}
        public void close(){proxy.close();}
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
