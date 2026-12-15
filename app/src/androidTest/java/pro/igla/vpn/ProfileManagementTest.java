package pro.igla.vpn;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.os.SystemClock;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ListView;
import android.widget.TextView;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class ProfileManagementTest {
    private final Instrumentation ins=InstrumentationRegistry.getInstrumentation();
    private IglaApp app;
    private Activity activity;
    private void main(Runnable action) { ins.runOnMainSync(action); }
    private void await(String stage,long timeout,BooleanSupplier ready) {
        long end=SystemClock.elapsedRealtime()+timeout;
        while(SystemClock.elapsedRealtime()<end) {
            AtomicReference<Boolean> ok=new AtomicReference<>(false);
            main(()->ok.set(ready.getAsBoolean()));
            if(ok.get()) { Log.i("ListQA",stage+" PASS"); return; }
            SystemClock.sleep(150);
        }
        AtomicReference<String> info=new AtomicReference<>();
        main(()->info.set(app.state+" size="+app.profiles.size()+" active="+app.active+" "+app.detail+" "+app.report));
        fail(stage+": "+info.get());
    }
    private View button(View v,String label) {
        if(v instanceof TextView && label.contentEquals(((TextView)v).getText())) return v;
        if(v instanceof ViewGroup) {
            ViewGroup g=(ViewGroup)v;
            for(int i=0;i<g.getChildCount();i++) {
                View child=button(g.getChildAt(i),label);
                if(child!=null) return child;
            }
        }
        return null;
    }
    private ListView list(View v) {
        if(v instanceof ListView) return (ListView)v;
        if(v instanceof ViewGroup) {
            ViewGroup g=(ViewGroup)v;
            for(int i=0;i<g.getChildCount();i++) {
                ListView child=list(g.getChildAt(i)); if(child!=null) return child;
            }
        }
        return null;
    }
    private void click(String label) {
        main(()->{
            View v=button(activity.getWindow().getDecorView(),label);
            assertNotNull(label,v); assertTrue(label+" enabled",v.isEnabled()); assertTrue(v.performClick());
        });
    }
    private void clipboard(String value) {
        // A previous external probe activity can remain in front of our task.
        try(java.io.InputStream in=new android.os.ParcelFileDescriptor.AutoCloseInputStream(ins.getUiAutomation().executeShellCommand("am force-stop pro.igla.qaprobe"))) {
            while(in.read()!=-1) {}
        } catch(java.io.IOException e) { throw new AssertionError(e); }
        await("clipboard window focus",15000,()->activity.hasWindowFocus());
        main(()->{
            activity.getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("QA",value));
            View v=button(activity.getWindow().getDecorView(),"Из буфера");
            assertNotNull(v); assertTrue(v.isEnabled()); assertTrue(v.performClick());
        });
    }
    private void row(int position) {
        main(()->{
            ListView view=list(activity.getWindow().getDecorView());
            assertNotNull(view);
            assertTrue(view.isEnabled());
            assertTrue("row "+position,view.performItemClick(new View(activity),position,position));
        });
    }
    @Test public void subscriptionMetadataHistoryFromClipboard() throws Exception {
        app=(IglaApp)ins.getTargetContext().getApplicationContext();
        activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        String profile="socks://10.0.2.2:1081#QA-metadata";
        try{
            await("metadata idle",10000,()->app.state==IglaApp.State.IDLE);
            main(()->{if(!app.profiles.isEmpty())app.queueListEdit(null,true);app.clearSubscriptionHistory();});
            clipboard("#profile-title: QA subscription\n#subscription-userinfo: upload=1;download=2;total=1000;expire=1900000000\n"+
                "#profile-update-interval: 12\n#routing-geo-update-interval: 24\n#UseChunkFiles: true\n"+
                "://autorouting/onadd/https://example.org/secret-token\n"+profile);
            await("metadata import",15000,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1);
            main(()->{
                assertEquals(profile,app.profiles.get(0).raw);
                String history=app.subscriptionHistory();
                assertTrue(history.contains("QA subscription"));
                assertTrue(history.contains("Лимит: 1000 Б"));
                assertTrue(history.contains("Интервал подписки: 12 ч"));
                assertTrue(history.contains("Интервал геобаз: 24 ч"));
                assertTrue(history.contains("UseChunkFiles проигнорирован"));
                assertTrue(history.contains("НЕ применены"));
                assertFalse(history.contains("secret-token"));
                assertFalse(history.contains(profile));
                assertNotNull(button(activity.getWindow().getDecorView(),"Подписки"));
            });
            click("Подписки");
            ins.waitForIdleSync();
            ins.sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK);
            ins.waitForIdleSync();
            clipboard("#profile-title: QA updated\n"+profile);
            await("metadata reimport",15000,()->app.state==IglaApp.State.IDLE&&!app.importing&&app.subscriptionHistory().contains("QA updated"));
            main(()->{
                assertEquals(1,app.profiles.size());
                assertFalse(app.subscriptionHistory().contains("QA subscription"));
                app.clearSubscriptionHistory();
                assertEquals(1,app.profiles.size());
                assertTrue(app.subscriptionHistory().contains("пуста"));
            });
            Log.i("ListQA","SUBSCRIPTION_METADATA_HISTORY PASS");
        }finally{main(()->{app.clearSubscriptionHistory();activity.finish();});}
    }

    @Test public void routingOfferPreviewRequiresConfirmation() throws Exception {
        app=(IglaApp)ins.getTargetContext().getApplicationContext();
        activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings oldRoute=repo.routing();DnsSettings oldDns=repo.dns();
        String oldEngine=app.engines.mode();
        String json="{\"Name\":\"QA routing\",\"GlobalProxy\":\"true\",\"RouteOrder\":\"block-proxy-direct\","
            +"\"DomainStrategy\":\"IPIfNonMatch\",\"RemoteDNSType\":\"DoU\",\"RemoteDNSIP\":\"8.8.8.8\","
            +"\"DomesticDNSType\":\"DoU\",\"DomesticDNSIP\":\"77.88.8.8\",\"DirectSites\":[\"example.org\"],\"FakeDNS\":\"false\"}";
        String encoded=java.util.Base64.getEncoder().encodeToString(json.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        try{
            await("routing import idle",10000,()->app.state==IglaApp.State.IDLE);
            main(()->{if(!app.profiles.isEmpty())app.queueListEdit(null,true);app.clearSubscriptionHistory();app.engines.mode(EngineManager.XRAY);});
            clipboard("socks://10.0.2.2:1081#routing\nincy://routing/onadd/"+encoded);
            await("routing receipt",15000,()->app.state==IglaApp.State.IDLE&&!app.importing&&app.routingOffers().size()==1);
            assertEquals(oldRoute.serialize(),repo.routing().serialize());assertEquals(oldDns.serialize(),repo.dns().serialize());
            AtomicReference<android.app.AlertDialog> dialog=new AtomicReference<>();
            main(()->dialog.set(((MainActivity)activity).previewRoutingOffer(app.routingOffers().get(0))));
            ins.waitForIdleSync();
            main(()->dialog.get().getButton(android.content.DialogInterface.BUTTON_NEGATIVE).performClick());
            ins.waitForIdleSync();
            assertEquals(oldRoute.serialize(),repo.routing().serialize());assertEquals(oldDns.serialize(),repo.dns().serialize());
            main(()->dialog.set(((MainActivity)activity).previewRoutingOffer(app.routingOffers().get(0))));
            ins.waitForIdleSync();
            main(()->dialog.get().getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick());
            ins.waitForIdleSync();
            assertEquals(RoutingSettings.Mode.CUSTOM,repo.routing().mode);
            assertEquals(RoutingSettings.DomainStrategy.IP_IF_NON_MATCH,repo.routing().domainStrategy);
            assertEquals("direct domain example.org",repo.routing().ruleText());
            assertEquals(oldRoute.apps,repo.routing().apps);assertEquals(oldRoute.packages,repo.routing().packages);
            assertEquals("udp://8.8.8.8:53",repo.dns().remote.address());
            assertEquals("udp://77.88.8.8:53",repo.dns().domestic.address());
            assertTrue(repo.dns().split);assertEquals(1,app.profiles.size());
            Log.i("ListQA","ROUTING_OFFER_CONSENT PASS");
        }finally{
            main(()->{app.engines.mode(oldEngine);app.clearSubscriptionHistory();activity.finish();});
            repo.saveAll(repo.connection(),oldRoute,oldDns);
        }
    }

    @Test public void subscriptionSourceVaultAndRemoval() throws Exception {
        app=(IglaApp)ins.getTargetContext().getApplicationContext();
        activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        android.content.SharedPreferences prefs=app.getSharedPreferences("servers",android.content.Context.MODE_PRIVATE);
        String old=prefs.getString(SubscriptionSources.KEY,"[]");
        String url="https://example.org/subscription?token=synthetic-secret";
        String id=SubscriptionSources.id(url);
        try{
            await("source idle",10000,()->app.state==IglaApp.State.IDLE);
            main(()->{if(!app.profiles.isEmpty())app.queueListEdit(null,true);});
            clipboard("socks://10.0.2.2:1081#QA-source");
            await("source profile imported",15000,()->app.state==IglaApp.State.IDLE&&!app.importing&&app.profiles.size()==1);
            String cipher=SubscriptionVault.seal(id,url);
            assertFalse(cipher.contains("synthetic-secret"));assertEquals(url,SubscriptionVault.open(id,cipher));
            assertNotEquals(cipher,SubscriptionVault.seal(id,url));
            try{SubscriptionVault.open(SubscriptionSources.id("https://example.org/other"),cipher);fail("AAD mismatch");}catch(java.security.GeneralSecurityException expected){}
            String[] parts=cipher.split("\\.");
            byte[] encrypted=java.util.Base64.getDecoder().decode(parts[1]);encrypted[0]^=1;
            try{SubscriptionVault.open(id,parts[0]+"."+java.util.Base64.getEncoder().encodeToString(encrypted));fail("tampered ciphertext");}
            catch(java.security.GeneralSecurityException expected){}
            Subscription.Result imported=Subscription.decodeResult("#profile-title: QA source\nsocks://10.0.2.2:1081#QA-source",
                java.util.Collections.emptyMap(),url);
            SubscriptionSources.Entry entry=SubscriptionSources.plan(null,cipher,imported,1234).entry;
            String saved=SubscriptionSources.write(java.util.Collections.emptyList(),entry,null);
            assertFalse(saved.contains(url));assertFalse(saved.contains("synthetic-secret"));
            assertTrue(prefs.edit().putString(SubscriptionSources.KEY,saved).commit());
            assertEquals(1,app.subscriptionSources().size());assertEquals(id,app.subscriptionSources().get(0).id);
            String original=app.profiles.get(0).raw;
            main(()->app.removeSubscriptionSource(id));
            assertTrue(app.subscriptionSources().isEmpty());
            assertEquals(1,app.profiles.size());assertEquals(original,app.profiles.get(0).raw);
            Log.i("ListQA","SUBSCRIPTION_SOURCE_VAULT PASS");
        }finally{
            prefs.edit().putString(SubscriptionSources.KEY,old).commit();
            main(()->activity.finish());
        }
    }

    @Test public void subscriptionScheduleOptInAndCancellation() throws Exception {
        app=(IglaApp)ins.getTargetContext().getApplicationContext();
        activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        android.content.SharedPreferences prefs=app.getSharedPreferences("servers",android.content.Context.MODE_PRIVATE);
        String old=prefs.getString(SubscriptionSources.KEY,"[]");
        String url="https://example.org/subscription?token=synthetic-schedule";
        String id=SubscriptionSources.id(url);
        try{
            await("schedule idle",10000,()->app.state==IglaApp.State.IDLE&&!app.importing);
            Subscription.Result imported=Subscription.decodeResult("#profile-update-interval: 12\nsocks://10.0.2.2:1081#QA-schedule",
                java.util.Collections.emptyMap(),url);
            SubscriptionSources.Entry entry=SubscriptionSources.plan(null,SubscriptionVault.seal(id,url),imported,System.currentTimeMillis()).entry;
            assertTrue(prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(java.util.Collections.emptyList(),entry,null)).commit());
            assertFalse(app.subscriptionSources().get(0).schedule.enabled());
            main(()->assertFalse(app.configureSubscriptionSource(id,24,true,false)));
            main(()->assertTrue(app.configureSubscriptionSource(id,-1,true,true)));
            SubscriptionSources.Entry scheduled=app.subscriptionSources().get(0);
            assertTrue(scheduled.schedule.enabled());assertEquals(12,scheduled.schedule.hours());assertTrue(scheduled.schedule.wifiOnly);
            awaitSubscriptionWork(true);
            main(()->assertTrue(app.configureSubscriptionSource(id,24,false,true)));
            assertEquals(24,app.subscriptionSources().get(0).schedule.hours());
            awaitSubscriptionWork(true);
            main(()->assertTrue(app.configureSubscriptionSource(id,0,true,false)));
            awaitSubscriptionWork(false);
            SubscriptionSources.Entry disabled=app.subscriptionSources().get(0);
            assertFalse(disabled.schedule.enabled());assertEquals(entry.updatedAt,disabled.updatedAt);
            assertEquals(entry.members,disabled.members);assertEquals(entry.cipher,disabled.cipher);
            assertFalse(app.importing);
            Log.i("ListQA","SUBSCRIPTION_SCHEDULE_OPT_IN PASS");
        }finally{
            main(()->app.configureSubscriptionSource(id,0,true,false));
            prefs.edit().putString(SubscriptionSources.KEY,old).commit();
            main(()->activity.finish());
        }
    }
    private void awaitSubscriptionWork(boolean enabled)throws Exception{
        long deadline=SystemClock.elapsedRealtime()+15000;
        while(SystemClock.elapsedRealtime()<deadline){
            java.util.List<androidx.work.WorkInfo> list=androidx.work.WorkManager.getInstance(app)
                .getWorkInfosForUniqueWork(SubscriptionRefreshWorker.WORK).get(5,java.util.concurrent.TimeUnit.SECONDS);
            long active=list.stream().filter(w->!w.getState().isFinished()).count();
            if(enabled?active==1:active==0)return;
            SystemClock.sleep(150);
        }
        fail("Unexpected WorkManager scheduling state: enabled="+enabled);
    }

    @Test public void geoUpdateOptInAndCancellation() throws Exception {
        app=(IglaApp)ins.getTargetContext().getApplicationContext();
        activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try{
            assertTrue(GeoUpdateWorker.configure(app,0,true,false));
            assertFalse(GeoUpdateWorker.policy(app).schedule.enabled());
            assertFalse(GeoUpdateWorker.configure(app,24,true,false));
            assertTrue(GeoUpdateWorker.configure(app,24,true,true));
            GeoUpdatePolicy enabled=GeoUpdateWorker.policy(app);
            assertTrue(enabled.schedule.enabled());assertEquals(24,enabled.schedule.hours());assertTrue(enabled.schedule.wifiOnly);
            androidx.work.WorkManager wm=androidx.work.WorkManager.getInstance(app);
            long end=android.os.SystemClock.elapsedRealtime()+15000;
            boolean found=false;
            while(android.os.SystemClock.elapsedRealtime()<end){
                java.util.List<androidx.work.WorkInfo> work=wm.getWorkInfosForUniqueWork(GeoUpdateWorker.WORK).get(5,java.util.concurrent.TimeUnit.SECONDS);
                if(work.stream().anyMatch(w->!w.getState().isFinished())){found=true;break;}
                android.os.SystemClock.sleep(150);
            }
            assertTrue("periodic geo work",found);
            assertTrue(GeoUpdateWorker.configure(app,0,true,false));
            assertFalse(GeoUpdateWorker.policy(app).schedule.enabled());
            assertNotEquals(enabled.revision,GeoUpdateWorker.policy(app).revision);
            end=android.os.SystemClock.elapsedRealtime()+15000;boolean cancelled=false;
            while(android.os.SystemClock.elapsedRealtime()<end){
                java.util.List<androidx.work.WorkInfo> work=wm.getWorkInfosForUniqueWork(GeoUpdateWorker.WORK).get(5,java.util.concurrent.TimeUnit.SECONDS);
                if(work.stream().noneMatch(w->!w.getState().isFinished())){cancelled=true;break;}
                android.os.SystemClock.sleep(150);
            }
            assertTrue("cancelled geo work",cancelled);
            Log.i("ListQA","GEO_UPDATE_OPT_IN PASS");
        }finally{GeoUpdateWorker.configure(app,0,true,false);main(()->activity.finish());}
    }
    @Test public void appendConnectSwitchDeleteAndClear() throws Exception {
        app=(IglaApp)ins.getTargetContext().getApplicationContext();
        activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        String a="socks://10.0.2.2:1081#QA-A", b="socks://10.0.2.2:1082#QA-B";
        try {
            await("initial idle",10000,()->app.state==IglaApp.State.IDLE);
            main(()->{app.engines.mode(EngineManager.XRAY);app.refresh();});
            main(()->{if(!app.profiles.isEmpty()) assertTrue(app.queueListEdit(null,true));});
            ins.waitForIdleSync();
            clipboard(a);
            await("clipboard import",15000,()->app.state==IglaApp.State.IDLE && app.profiles.size()==1);
            clipboard(a+"\n"+b+"\n"+b+"\nsocks://10.0.2.2:1081#Renamed");
            await("append and deduplicate",15000,()->app.state==IglaApp.State.IDLE && app.profiles.size()==2);
            main(()->{
                assertEquals(a,app.profiles.get(0).raw);
                assertEquals(b,app.profiles.get(1).raw);
                assertEquals(2,Subscription.decode(app.exportProfiles()).size());
            });
            main(()->{
                assertNull("manual speed removed",button(activity.getWindow().getDecorView(),"Проверить скорость"));
                assertNull("auto pick removed",button(activity.getWindow().getDecorView(),"Автоподбор"));
                assertNotNull(button(activity.getWindow().getDecorView(),"Ядро: Xray"));
                assertEquals("",app.exportProfiles(true));
                assertNotNull(button(activity.getWindow().getDecorView(),"Нет активного сервера"));
            });
            row(1);
            main(()->assertTrue("list remains scrollable when starting",list(activity.getWindow().getDecorView()).isEnabled()));
            await("tap connects",45000,()->app.state==IglaApp.State.ACTIVE && app.active==0);
            row(2);
            main(()->assertTrue("list remains scrollable when switching",list(activity.getWindow().getDecorView()).isEnabled()));
            await("tap switches",45000,()->app.state==IglaApp.State.ACTIVE && app.active==1);
            click("Отключить VPN");
            await("global stop",20000,()->app.state==IglaApp.State.IDLE && app.active==-1);
            main(()->{
                assertNotNull(button(activity.getWindow().getDecorView(),"Нет активного сервера"));
                assertNull(button(activity.getWindow().getDecorView(),"Проверить скорость"));
                assertFalse(button(activity.getWindow().getDecorView(),"Отключить VPN").isEnabled());
                assertNull(button(activity.getWindow().getDecorView(),"◉"));
                assertNull(button(activity.getWindow().getDecorView(),"●"));
            });
            main(()->{assertTrue(app.queueListEdit(app.profiles.get(0),false));});
            await("single delete",3000,()->app.profiles.size()==1 && app.profiles.get(0).raw.equals(b) && app.selected==0);
            main(()->app.restoreBackup());
            await("restore delete",3000,()->app.profiles.size()==2);
            main(()->{assertTrue(app.queueListEdit(null,true));});
            await("clear and backup",3000,()->app.profiles.isEmpty() && app.hasBackup());
            main(()->app.restoreBackup());
            await("restore clear",3000,()->app.profiles.size()==2);
            // Default proxy scan uses a QA-only trusted fixture, without a system VPN.
            main(()->{
                app.update(IglaApp.State.SCANNING,"QA verified export");
                activity.startForegroundService(new Intent(activity,TunnelService.class)
                    .setAction(TunnelService.SCAN).putExtra("minimum",0.1).putExtra("maximum_ping",60000L).putExtra("scan_tun",false));
            });
            await("verified export scan",120000,()->{
                android.net.ConnectivityManager cm=app.getSystemService(android.net.ConnectivityManager.class);
                android.net.Network n=cm.getActiveNetwork();
                android.net.NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
                assertTrue("no system VPN during scan",caps==null||!caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN));
                return app.state==IglaApp.State.IDLE && app.verifiedCount()==1;
            });
            main(()->{
                assertEquals(a,app.exportProfiles(true).trim());
                assertTrue(app.exportProfiles(false).contains(b));
            });
            main(()->{
                app.update(IglaApp.State.SCANNING,"QA high ping gate");
                activity.startForegroundService(new Intent(activity,TunnelService.class)
                    .setAction(TunnelService.SCAN).putExtra("minimum",2.0).putExtra("maximum_ping",1L));
            });
            await("bad rows retained",45000,()->app.state==IglaApp.State.IDLE && app.profiles.size()==2 && app.scanResults.size()==2 && app.scanResults.values().stream().allMatch(ScanPolicy.Result::bad));
            main(()->{
                app.update(IglaApp.State.SCANNING,"QA delete bad");
                activity.startForegroundService(new Intent(activity,TunnelService.class)
                    .setAction(TunnelService.SCAN).putExtra("minimum",2.0).putExtra("maximum_ping",1L).putExtra("scan_delete_bad",true));
            });
            await("confirmed bad cleanup",45000,()->app.state==IglaApp.State.IDLE && app.profiles.isEmpty() && app.hasBackup());
            main(()->app.restoreBackup());
            await("restore scan backup",3000,()->app.profiles.size()==2);
        } finally {
            main(()->{
                if(app.state!=IglaApp.State.IDLE)
                    activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }
}
