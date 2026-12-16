package pro.igla.vpn;

import android.app.Activity;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;
import android.util.Log;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.util.concurrent.atomic.AtomicBoolean;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class SingleApkRuntimeTest {
    @Test public void wireguardExperimentWithExternalPeer() throws Exception{
        assertTrue("Dedicated isolated WireGuard QA build",BuildConfig.QA_WIREGUARD&&BuildConfig.QA_PROXY_FIXTURE);
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle WG experiment");
        java.io.File dir=app.getFilesDir(),input=new java.io.File(dir,"qa-wg-input.json");
        org.json.JSONObject keys;
        try(java.io.InputStream in=new java.io.FileInputStream(input)){
            java.io.ByteArrayOutputStream b=new java.io.ByteArrayOutputStream();byte[] buf=new byte[512];int n;
            while((n=in.read(buf))!=-1){if(b.size()+n>2048)throw new java.io.IOException("QA input too large");b.write(buf,0,n);}
            keys=new org.json.JSONObject(b.toString("UTF-8"));
        }finally{input.delete();}
        String privateKey=keys.getString("server"),first=keys.getString("first"),second=keys.getString("second");
        assertNotEquals(first,second);
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings old=repo.routing();DnsSettings oldDns=repo.dns();ConnectionSettings oldConn=repo.connection();
        try{
            repo.saveAll(new ConnectionSettings(1500,18,false),new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,
                java.util.Collections.emptyList(),java.util.Collections.emptyList(),RoutingSettings.parseRules("direct ip 198.51.100.42/32\ndirect ip 2001:db8::42/128"),false,java.util.Collections.emptyList()),DnsSettings.defaults());
            ins.runOnMainSync(()->{app.engines.mode(EngineManager.SING);if(!app.profiles.isEmpty())app.queueListEdit(null,true);app.importServers("socks://10.0.2.2:1081#wg-qa");});
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"WG fixture imported");
            int phase=0;
            for(String publicKey:new String[]{first,second}){
                phase++;
                ins.runOnMainSync(()->{
                    app.qaWireguard=new WireguardExperiment(privateKey,publicKey);app.select(0);
                    app.update(IglaApp.State.STARTING,"QA WireGuard");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE||app.state==IglaApp.State.IDLE,60000,"WG native session "+phase);
                assertEquals(app.detail,IglaApp.State.ACTIVE,app.state);assertEquals(EngineManager.SING,app.activeEngine);
                writeWgPhase(dir,"ready"+phase);
                Log.i("SingleApkQA","WG_QA_ACTIVE phase="+phase);
                final int current=phase;
                await(ins,()->new java.io.File(dir,"qa-wg-done"+current).isFile()||app.state!=IglaApp.State.ACTIVE,120000,"WG external peer phase "+phase);
                assertEquals(app.detail,IglaApp.State.ACTIVE,app.state);assertTrue(new java.io.File(dir,"qa-wg-done"+phase).delete());
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,60000,"WG stop "+phase);
                app.qaWireguard=null;writeWgPhase(dir,"stopped"+phase);
                Log.i("SingleApkQA","WG_QA_STOPPED phase="+phase);
            }
            // Host leaves the peer and reserved destination routes installed
            // to prove they fail after the Android native endpoint closes.
            await(ins,()->new java.io.File(dir,"qa-wg-final").isFile(),30000,"WG post-stop peer check");
            assertTrue(new java.io.File(dir,"qa-wg-final").delete());
            Log.i("SingleApkQA","WG_QA_LIFECYCLE PASS");
        }finally{
            app.qaWireguard=null;
            ins.runOnMainSync(()->{if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));activity.finish();});
            repo.saveAll(oldConn,old,oldDns);
        }
    }
    private static void writeWgPhase(java.io.File dir,String phase)throws Exception{
        java.io.File tmp=new java.io.File(dir,"qa-wg-phase.tmp"),target=new java.io.File(dir,"qa-wg-phase");
        try(java.io.FileOutputStream out=new java.io.FileOutputStream(tmp)){out.write(phase.getBytes(java.nio.charset.StandardCharsets.US_ASCII));out.getFD().sync();}
        if(!tmp.renameTo(target))throw new java.io.IOException("QA phase publication");
    }

    @Test public void shareLanThroughBothActiveCores() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle sharing");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings old=repo.routing();DnsSettings oldDns=repo.dns();ConnectionSettings oldConn=repo.connection();
        try{
            // LAN sharing must be pinned to proxy, even when the phone's
            // ordinary routing sends this destination DIRECT.
            repo.saveAll(new ConnectionSettings(1500,18,false),
                new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,java.util.Collections.emptyList(),
                    java.util.Collections.emptyList(),RoutingSettings.parseRules("direct ip 198.51.100.42/32\ndirect ip 2001:db8::42/128"),false,java.util.Collections.emptyList()),DnsSettings.defaults());
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:1081#share-one\nsocks://10.0.2.2:1086#share-two");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==2,15000,"share import");
                ins.runOnMainSync(()->{
                    app.select(0);app.update(IglaApp.State.STARTING,"QA share");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE||app.state==IglaApp.State.IDLE,60000,"share connect "+engine);
                assertEquals(app.detail,IglaApp.State.ACTIVE,app.state);
                assertNotNull(activity.findViewById(android.R.id.content).findViewWithTag("share-vpn"));
                java.util.List<ShareLan> lans=ShareLan.list();assertFalse("LAN interface required",lans.isEmpty());
                ShareLan lan=lans.get(0);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.SHARE_START).putExtra("lan",lan.label()).putExtra("port",10809)));
                await(ins,()->app.shareGateway!=null&&app.shareGateway.running(),10000,"share listener");
                ShareGateway g=app.shareGateway;
                try(java.net.Socket s=shareClient(g)){
                    ShareProtocol.write(s.getOutputStream(),"CONNECT 198.51.100.42:80 HTTP/1.1\r\n\r\n");
                    assertTrue(ShareProtocol.header(s.getInputStream()).startsWith("HTTP/1.1 407"));
                }
                try(java.net.Socket s=shareClient(g)){
                    s.getOutputStream().write(new byte[]{5,1,0});s.getOutputStream().flush();
                    assertArrayEquals(new byte[]{5,(byte)255},ShareProtocol.bytes(s.getInputStream(),2));
                }
                String tag=engine.equals(EngineManager.XRAY)?"xray":"sing";
                try(java.net.Socket s=shareClient(g)){
                    shareHttp(s,g,"198.51.100.42:80");
                    shareResponse(s,"/geo-share-"+tag+"-http");
                }
                try(java.net.Socket s=shareClient(g)){
                    shareSocks(s,g,"2001:db8::42",80,1);
                    shareResponse(s,"/geo-share-"+tag+"-socks");
                }
                try(java.net.Socket s=shareClient(g)){shareSocks(s,g,"0.0.0.0",0,3);}
                Log.i("SingleApkQA","SHARE_UDP_DISABLED PASS engine="+engine);
                Log.i("SingleApkQA","SHARE_AUTH_ROUTE PASS engine="+engine);
                assertTrue(g.status().contains("↓"));assertFalse(g.clientIds().isEmpty());
                java.net.Socket held=shareClient(g);shareHttp(held,g,"198.51.100.42:80");
                ShareProtocol.write(held.getOutputStream(),"GET /stall HTTP/1.1\r\nHost: 198.51.100.42\r\nConnection: close\r\n\r\n");
                ShareProtocol.header(held.getInputStream());
                String peer=held.getLocalAddress().getHostAddress();
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.SHARE_REVOKE).putExtra("client",peer)));
                assertShareClosed(held);held.close();
                try(java.net.Socket denied=shareClient(g)){
                    ShareProtocol.write(denied.getOutputStream(),"CONNECT 198.51.100.42:80 HTTP/1.1\r\n\r\n");assertShareClosed(denied);
                }catch(java.net.ConnectException allowed){}
                Log.i("SingleApkQA","SHARE_REVOKE PASS engine="+engine);
                ins.runOnMainSync(()->{
                    app.select(1);app.update(IglaApp.State.SWITCHING,"QA share switch");
                    activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.SWITCH));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE||app.state==IglaApp.State.IDLE,60000,"share switched");
                assertEquals(app.detail,IglaApp.State.ACTIVE,app.state);assertFalse(g.running());assertNull(app.shareGateway);
                assertShareListenerClosed(g);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.SHARE_START).putExtra("lan",lan.label()).putExtra("port",10809)));
                await(ins,()->app.shareGateway!=null&&app.shareGateway.running(),10000,"share restart");
                ShareGateway next=app.shareGateway;assertNotEquals(g.password,next.password);assertEquals(g.port,next.port);
                Log.i("SingleApkQA","SHARE_REBIND PASS engine="+engine+" port="+next.port);
                java.net.Socket open=shareClient(next);shareHttp(open,next,"198.51.100.42:80");
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,60000,"share disconnected");
                assertShareClosed(open);open.close();assertFalse(next.running());assertNull(app.shareGateway);assertShareListenerClosed(next);
                Log.i("SingleApkQA","SHARE_LIFECYCLE PASS engine="+engine);
            }
        }finally{
            ins.runOnMainSync(()->{if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));activity.finish();});
            repo.saveAll(oldConn,old,oldDns);
        }
    }
    @Test public void shareUdpThroughBothActiveCores() throws Exception{
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle UDP sharing");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings old=repo.routing();DnsSettings oldDns=repo.dns();ConnectionSettings oldConn=repo.connection();
        try{
            repo.saveAll(new ConnectionSettings(1500,18,false),new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,
                java.util.Collections.emptyList(),java.util.Collections.emptyList(),RoutingSettings.parseRules("direct ip 198.51.100.42/32\ndirect ip 2001:db8::42/128"),false,java.util.Collections.emptyList()),DnsSettings.defaults());
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                ins.runOnMainSync(()->{app.engines.mode(engine);if(!app.profiles.isEmpty())app.queueListEdit(null,true);app.importServers("socks://10.0.2.2:1081#share-udp");});
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"UDP import");
                ins.runOnMainSync(()->{app.select(0);app.update(IglaApp.State.STARTING,"QA UDP");activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));});
                await(ins,()->app.state==IglaApp.State.ACTIVE||app.state==IglaApp.State.IDLE,60000,"UDP connect");
                assertEquals(app.detail,IglaApp.State.ACTIVE,app.state);
                java.util.List<ShareLan> lans=ShareLan.list();assertFalse(lans.isEmpty());ShareLan lan=lans.get(0);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.SHARE_START).putExtra("lan",lan.label()).putExtra("port",10809).putExtra("udp",true)));
                await(ins,()->app.shareGateway!=null&&app.shareGateway.running(),10000,"UDP LAN listener");
                ShareGateway g=app.shareGateway;assertTrue(g.udpEnabled);
                try(java.net.Socket control=shareClient(g);java.net.DatagramSocket udp=new java.net.DatagramSocket(new java.net.InetSocketAddress(lan.address,0))){
                    java.io.InputStream in=control.getInputStream();java.io.OutputStream out=control.getOutputStream();
                    out.write(new byte[]{5,1,2});out.flush();assertArrayEquals(new byte[]{5,2},ShareProtocol.bytes(in,2));
                    byte[] u=g.user.getBytes(java.nio.charset.StandardCharsets.US_ASCII),p=g.password.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                    out.write(1);out.write(u.length);out.write(u);out.write(p.length);out.write(p);out.flush();assertArrayEquals(new byte[]{1,0},ShareProtocol.bytes(in,2));
                    out.write(new byte[]{5,3,0,1});out.write(lan.address.getAddress());out.write(udp.getLocalPort()>>8);out.write(udp.getLocalPort()&255);out.flush();
                    byte[] reply=ShareProtocol.bytes(in,10);assertEquals("UDP associate",0,reply[1]);
                    assertArrayEquals(lan.address.getAddress(),java.util.Arrays.copyOfRange(reply,4,8));
                    int relay=((reply[8]&255)<<8)|(reply[9]&255);assertTrue(relay>0);udp.connect(lan.address,relay);udp.setSoTimeout(8000);
                    for(String host:new String[]{"198.51.100.42","2001:db8::42"}){
                        byte[] frame=shareUdpFrame(host,12345,"igla-udp".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                        udp.send(new java.net.DatagramPacket(frame,frame.length));
                        java.net.DatagramPacket response=new java.net.DatagramPacket(new byte[16384],16384);udp.receive(response);
                        assertArrayEquals(shareUdpFrame(host,12345,"igla-udp-ok".getBytes(java.nio.charset.StandardCharsets.US_ASCII)),java.util.Arrays.copyOf(response.getData(),response.getLength()));
                    }
                    byte[] dns=new byte[]{0x12,0x34,1,0,0,1,0,0,0,0,0,0,4,'s','h','a','r',7,'e','x','a','m','p','l','e',0,0,1,0,1};
                    byte[] request=shareUdpFrame("198.51.100.53",53,dns);udp.send(new java.net.DatagramPacket(request,request.length));
                    java.net.DatagramPacket response=new java.net.DatagramPacket(new byte[16384],16384);udp.receive(response);byte[] result=response.getData();
                    assertEquals(0x12,result[10]&255);assertEquals(0x34,result[11]&255);assertEquals(71,result[response.getLength()-1]&255);
                    Log.i("SingleApkQA","SHARE_UDP_ROUTE PASS engine="+engine);
                    // A different local UDP source port must not use this association.
                    try(java.net.DatagramSocket other=new java.net.DatagramSocket(new java.net.InetSocketAddress(lan.address,0))){
                        other.connect(lan.address,relay);other.setSoTimeout(600);other.send(new java.net.DatagramPacket(request,request.length));
                        try{other.receive(new java.net.DatagramPacket(new byte[512],512));fail("UDP peer spoof");}catch(java.net.SocketTimeoutException expected){}
                    }
                    ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                    await(ins,()->app.state==IglaApp.State.IDLE,60000,"UDP disconnect");assertShareClosed(control);
                    assertFalse(g.running());assertNull(app.shareGateway);assertShareListenerClosed(g);
                    Log.i("SingleApkQA","SHARE_UDP_STOP PASS engine="+engine);
                }
            }
        }finally{ins.runOnMainSync(()->{if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));activity.finish();});repo.saveAll(oldConn,old,oldDns);}
    }
    private static byte[] shareUdpFrame(String host,int port,byte[] body)throws Exception{
        byte[] ip=java.net.InetAddress.getByName(host).getAddress();
        java.io.ByteArrayOutputStream b=new java.io.ByteArrayOutputStream();b.write(new byte[]{0,0,0,(byte)(ip.length==4?1:4)});b.write(ip);b.write(port>>8);b.write(port&255);b.write(body);return b.toByteArray();
    }

    private static java.net.Socket shareClient(ShareGateway g)throws Exception{
        java.net.Socket s=new java.net.Socket();
        try{s.bind(new java.net.InetSocketAddress(g.lan.address,0));s.connect(new java.net.InetSocketAddress(g.lan.address,g.port),5000);s.setSoTimeout(5000);return s;}
        catch(Exception failure){s.close();throw failure;}
    }
    private static void shareHttp(java.net.Socket s,ShareGateway g,String authority)throws Exception{
        ShareProtocol.write(s.getOutputStream(),"CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\nProxy-Authorization: Basic "+ShareProtocol.basic(g.user,g.password)+"\r\n\r\n");
        String response=ShareProtocol.header(s.getInputStream());assertTrue(response,response.startsWith("HTTP/1.1 200"));
    }
    private static void shareSocks(java.net.Socket s,ShareGateway g,String host,int port,int cmd)throws Exception{
        java.io.OutputStream out=s.getOutputStream();java.io.InputStream in=s.getInputStream();
        out.write(new byte[]{5,1,2});out.flush();assertArrayEquals(new byte[]{5,2},ShareProtocol.bytes(in,2));
        byte[] user=g.user.getBytes(java.nio.charset.StandardCharsets.US_ASCII),pass=g.password.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        out.write(1);out.write(user.length);out.write(user);out.write(pass.length);out.write(pass);out.flush();
        assertArrayEquals(new byte[]{1,0},ShareProtocol.bytes(in,2));
        byte[] ip=java.net.InetAddress.getByName(host).getAddress();
        java.io.ByteArrayOutputStream request=new java.io.ByteArrayOutputStream();
        request.write(new byte[]{5,(byte)cmd,0,(byte)(ip.length==4?1:4)});request.write(ip);request.write(port>>8);request.write(port&255);
        out.write(request.toByteArray());out.flush();
        byte[] reply=ShareProtocol.bytes(in,10);assertEquals(5,reply[0]);assertEquals(cmd==1?0:7,reply[1]);
    }
    private static void shareResponse(java.net.Socket s,String path)throws Exception{
        ShareProtocol.write(s.getOutputStream(),"GET "+path+" HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n");
        assertTrue(ShareProtocol.header(s.getInputStream()).startsWith("HTTP/1.1 200"));
        assertEquals("GEO_PROXY_OK",new String(ShareProtocol.bytes(s.getInputStream(),12),java.nio.charset.StandardCharsets.US_ASCII));
    }
    private static void assertShareClosed(java.net.Socket s)throws Exception{
        try{assertEquals(-1,s.getInputStream().read());}catch(java.net.SocketTimeoutException timeout){throw timeout;}catch(java.net.SocketException closed){}
    }
    private static void assertShareListenerClosed(ShareGateway g)throws Exception{
        try(java.net.Socket s=shareClient(g)){fail("LAN listener still reachable");}catch(java.net.ConnectException expected){}
    }

    @Test public void settingsFooterHelpSaveCancel() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before settings UI");
        MainActivity activity=(MainActivity)ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings oldRoute=repo.routing(); DnsSettings oldDns=repo.dns();
        java.util.concurrent.atomic.AtomicReference<android.app.Dialog> dialog=new java.util.concurrent.atomic.AtomicReference<>();
        try {
            repo.saveDns(DnsSettings.defaults());repo.saveRouting(RoutingSettings.defaults());
            for(boolean dns:new boolean[]{false,true}) {
                ins.runOnMainSync(()->dialog.set(dns?activity.showDns():activity.showRouting()));
                ins.waitForIdleSync();
                ins.runOnMainSync(()->{
                    android.app.Dialog d=dialog.get();
                    assertNotNull(d);assertTrue(d.isShowing());
                    android.view.View root=d.getWindow().getDecorView();
                    android.view.View scroll=root.findViewWithTag("settings-scroll");
                    android.view.View footer=root.findViewWithTag("settings-footer");
                    android.view.View help=root.findViewWithTag("settings-help");
                    android.view.View save=root.findViewWithTag("settings-save");
                    android.view.View cancel=root.findViewWithTag("settings-cancel");
                    assertNotNull(scroll);assertNotNull(footer);assertNotNull(help);
                    assertNotNull(save);assertNotNull(cancel);
                    assertNotSame(scroll,footer.getParent());
                    android.widget.LinearLayout form=(android.widget.LinearLayout)((android.widget.ScrollView)scroll).getChildAt(0);
                    assertTrue("form spacing",form.getPaddingLeft()>0);
                    for(int i=0;i<form.getChildCount();i++) {
                        android.widget.LinearLayout.LayoutParams lp=(android.widget.LinearLayout.LayoutParams)form.getChildAt(i).getLayoutParams();
                        assertTrue("positive space after each setting",lp.bottomMargin>0);
                    }
                    android.graphics.Rect visible=new android.graphics.Rect();
                    assertTrue("Save is visible",save.getGlobalVisibleRect(visible));
                    assertEquals("Save fully visible",save.getHeight(),visible.height());
                    assertTrue("Cancel is visible",cancel.getGlobalVisibleRect(visible));
                    assertEquals("Cancel fully visible",cancel.getHeight(),visible.height());
                    help.performClick();
                });
                ins.waitForIdleSync();
                ins.sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK);
                ins.waitForIdleSync();
                ins.runOnMainSync(()->{
                    android.app.Dialog d=dialog.get();assertTrue("help closes without discarding form",d.isShowing());
                    android.view.View root=d.getWindow().getDecorView();
                    String fieldTag=dns?"settings-remote-dns":"settings-routing-sites";
                    String draft=dns?"tcp://192.0.2.53:53":"cancel.example";
                    ((android.widget.EditText)root.findViewWithTag(fieldTag)).setText(draft);
                    root.findViewWithTag("settings-tab-0").performClick();
                    assertNotNull(root.findViewWithTag("settings-engine"));
                    root.findViewWithTag("settings-tab-4").performClick();
                    assertNotNull(root.findViewWithTag("settings-scan-ping"));
                    root.findViewWithTag(dns?"settings-tab-3":"settings-tab-2").performClick();
                    assertEquals("draft survives tab switch",draft,((android.widget.EditText)root.findViewWithTag(fieldTag)).getText().toString());
                    root.findViewWithTag("settings-cancel").performClick();
                    assertFalse(d.isShowing());
                });
                assertTrue(repo.routing().sites.isEmpty());
                assertEquals(DnsSettings.defaults().remote.address(),repo.dns().remote.address());
                ins.runOnMainSync(()->dialog.set(dns?activity.showDns():activity.showRouting()));
                ins.waitForIdleSync();
                ins.runOnMainSync(()->{
                    android.app.Dialog d=dialog.get();android.view.View root=d.getWindow().getDecorView();
                    if(dns) ((android.widget.EditText)root.findViewWithTag("settings-remote-dns")).setText("tcp://192.0.2.53:53");
                    else {
                        ((android.widget.Spinner)root.findViewWithTag("settings-routing-mode")).setSelection(RoutingSettings.Mode.SELECTED.ordinal());
                        ((android.widget.EditText)root.findViewWithTag("settings-routing-sites")).setText("saved.example");
                    }
                    root.findViewWithTag("settings-save").performClick();
                    assertFalse("valid save closes dialog",d.isShowing());
                });
                if(dns) assertEquals("tcp://192.0.2.53:53",repo.dns().remote.address());
                else {
                    assertEquals(java.util.Collections.singletonList("saved.example"),repo.routing().sites);
                    repo.saveRouting(RoutingSettings.defaults());
                }
            }
            Log.i("SingleApkQA","SETTINGS_FOOTER_HELP_SAVE_CANCEL PASS");
            Log.i("SingleApkQA","SETTINGS_TABS_DRAFT PASS");
        } finally {
            repo.saveDns(DnsSettings.defaults());repo.saveRouting(oldRoute);repo.saveDns(oldDns);
            ins.runOnMainSync(()->{if(dialog.get()!=null)dialog.get().dismiss();activity.finish();});
        }
    }

    @Test public void clipboardFilterAndExportState() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before import");
        ins.runOnMainSync(()->{
            if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
            app.importServers("socks://192.0.2.1:1080#One socks://192.0.2.2:1080#Two socks://192.0.2.3:1080#Three");
        });
        await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==3,15000,"flattened clipboard list");
        ins.runOnMainSync(()->{
            java.util.List<Profile> original=new java.util.ArrayList<>(app.profiles);
            app.update(IglaApp.State.SCANNING,"QA");
            app.beginScan(2.0,ScanPolicy.DEFAULT_MAX_PING_MS,false,true,false);
            ScanPolicy.Result good=new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,100,3,"QA");
            ScanPolicy.Result bad=new ScanPolicy.Result(ScanPolicy.Verdict.SLOW,100,1,"QA");
            ScanPolicy.Result unknown=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"Infrastructure");
            app.scanMeasured(original,0,bad,true);
            assertEquals(2,app.profiles.size());
            app.scanMeasured(original,1,good,true);
            assertEquals(1,app.verifiedCount());
            assertEquals(original.get(1).raw+"\n",app.exportProfiles(true));
            app.scanMeasured(original,2,unknown,true);
            app.scanFinished(original,java.util.Arrays.asList(bad,good,unknown),true);
            assertEquals(IglaApp.State.IDLE,app.state);
            assertEquals(2,app.profiles.size());
            assertTrue(app.hasBackup());
            app.restoreBackup();
            assertEquals(3,app.profiles.size());
            app.queueListEdit(null,true);
            Log.i("SingleApkQA","CLIPBOARD_FILTER_EXPORT PASS");
        });
    }
    @Test public void failedPreflightAndFastCancelDoNotEnableVpn() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
        try {
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}) {
                await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle");
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:1084#QA-REJECT\nsocks://10.0.2.2:1085#QA-STALL");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==2,15000,"import");
                ins.runOnMainSync(()->{
                    app.select(0);app.update(IglaApp.State.STARTING,"QA reject");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                awaitOrdinaryIdle(ins,app,cm,30000);
                ins.runOnMainSync(()->assertEquals("Нет подключения",app.detail));
                Log.i("SingleApkQA","PREFLIGHT_REJECT_NO_TUN PASS engine="+engine);
                ins.runOnMainSync(()->{
                    app.select(1);app.update(IglaApp.State.STARTING,"QA stall");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.STARTING&&app.detail.startsWith("Проверка сервера без VPN"),15000,"preflight started");
                SystemClock.sleep(600);
                assertOrdinary(cm);
                long start=SystemClock.elapsedRealtime();
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                awaitOrdinaryIdle(ins,app,cm,3500);
                Log.i("SingleApkQA","FAST_CANCEL_NO_TUN PASS engine="+engine+" ms="+(SystemClock.elapsedRealtime()-start));
            }
        } finally {
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE) activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }
    private static void assertOrdinary(ConnectivityManager cm) {
        Network n=cm.getActiveNetwork();
        NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
        assertTrue("preflight must never activate VPN",caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
    }
    private static void awaitOrdinaryIdle(android.app.Instrumentation ins,IglaApp app,ConnectivityManager cm,long max) {
        long end=SystemClock.elapsedRealtime()+max;
        while(SystemClock.elapsedRealtime()<end) {
            assertOrdinary(cm);
            AtomicBoolean idle=new AtomicBoolean();
            ins.runOnMainSync(()->idle.set(app.state==IglaApp.State.IDLE));
            if(idle.get()) return;
            SystemClock.sleep(50);
        }
        fail("ordinary idle deadline");
    }
    @Test public void importedNameGroupsExpandWithoutChangingSelection() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before name groups");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try {
            ins.runOnMainSync(()->{
                if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                app.importServers("socks://192.0.2.10:1080#Germany\nsocks://192.0.2.11:1080#Japan\nsocks://192.0.2.12:1080#germany");
            });
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==3,15000,"grouped import");
            ins.runOnMainSync(()->{
                android.widget.ListView list=findList(activity.getWindow().getDecorView());
                assertNotNull(list);
                android.widget.ListAdapter rows=list.getAdapter();
                assertEquals("header + group + two children + singleton",5,rows.getCount());
                assertNull(rows.getItem(1));
                assertSame(app.profiles.get(0),rows.getItem(2));
                assertSame(app.profiles.get(2),rows.getItem(3));
                assertSame(app.profiles.get(1),rows.getItem(4));
                app.select(1);
                list.performItemClick(null,1,rows.getItemId(1));
                assertEquals("collapsed group",3,rows.getCount());
                assertEquals(1,app.selected);
                assertSame(app.profiles.get(1),rows.getItem(2));
                app.importServers("trojan://test@192.0.2.13:443#Germany");
            });
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==4,15000,"append into existing group");
            ins.runOnMainSync(()->{
                android.widget.ListView list=findList(activity.getWindow().getDecorView());
                assertNotNull(list);
                android.widget.ListAdapter rows=list.getAdapter();
                assertEquals("group stays collapsed across import",3,rows.getCount());
                list.performItemClick(null,1,rows.getItemId(1));
                assertEquals(6,rows.getCount());
                assertSame(app.profiles.get(0),rows.getItem(2));
                assertSame(app.profiles.get(2),rows.getItem(3));
                assertSame(app.profiles.get(3),rows.getItem(4));
                assertSame(app.profiles.get(1),rows.getItem(5));
                assertEquals(1,app.selected);
                assertEquals(4,Subscription.decode(app.exportProfiles()).size());
                Log.i("SingleApkQA","NAME_GROUP_IMPORT_COLLAPSE_EXPORT PASS");
            });
        } finally {
            ins.runOnMainSync(()->{
                if(app.state==IglaApp.State.IDLE && !app.importing && !app.profiles.isEmpty()) app.queueListEdit(null,true);
                activity.finish();
            });
        }
    }

    private static android.widget.ListView findList(android.view.View view) {
        if(view instanceof android.widget.ListView) return (android.widget.ListView)view;
        if(view instanceof android.view.ViewGroup) {
            android.view.ViewGroup parent=(android.view.ViewGroup)view;
            for(int i=0;i<parent.getChildCount();i++) {
                android.widget.ListView found=findList(parent.getChildAt(i));
                if(found!=null) return found;
            }
        }
        return null;
    }

    // Phase 1 is intentionally killed after the durable commit. The external
    // runner must see the death and run phase 2 in a different Android process.
    @Test public void scanCheckpointKillProcessAfterCommit() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before process death");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        ins.runOnMainSync(()->{
            app.engines.mode(EngineManager.XRAY);
            if(!app.profiles.isEmpty())app.queueListEdit(null,true);
            app.importServers("socks://10.0.2.2:1082#death-removed\nsocks://10.0.2.2:1081#death-first\nsocks://10.0.2.2:1086#death-pending");
        });
        await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==3,15000,"process death import");
        ins.runOnMainSync(()->{
            java.util.List<Profile> original=new java.util.ArrayList<>(app.profiles);
            app.update(IglaApp.State.SCANNING,"QA prepare removal");
            app.beginScan(0.1,60000L,false,true,false);
            // Deterministic unsuitable verdict; the real production transaction
            // must write the removed profile and original backup atomically.
            app.scanMeasured(original,0,new ScanPolicy.Result(ScanPolicy.Verdict.SLOW,50,0.01,"QA",true),true);
            assertEquals(1,app.checkpointRemoved());assertEquals(2,app.profiles.size());
            app.update(IglaApp.State.IDLE,"QA prepare actual scan");
            Runnable previous=app.listener;
            app.listener=()->{
                if(previous!=null)previous.run();
                if(app.state!=IglaApp.State.SCANNING||app.checkpointCount()!=1)return;
                assertEquals(1,app.verifiedCount());assertEquals(1,app.checkpointRemoved());
                assertTrue(app.exportProfiles(true).contains("#death-first"));
                assertFalse(app.exportProfiles(true).contains("#death-pending"));
                assertEquals(3,Subscription.decode(app.getSharedPreferences("servers",android.content.Context.MODE_PRIVATE)
                    .getString("scan_backup","")).size());
                // No stopService, pause, Activity finish, or lifecycle cleanup.
                // Called inside the synchronous result publication callback;
                // the next server has not been measured.
                Log.i("SingleApkQA","SCAN_PROCESS_KILL_READY pid="+android.os.Process.myPid()+" completed=1 removed=1");
                android.os.Process.killProcess(android.os.Process.myPid());
            };
            app.update(IglaApp.State.SCANNING,"QA actual scan before kill");
            activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.SCAN)
                .putExtra("minimum",0.1).putExtra("maximum_ping",60000L).putExtra("scan_tun",false)
                .putExtra("scan_delete_bad",true).putExtra("scan_resume",true));
        });
        Thread.sleep(120000);
        fail("Process should have been killed after first committed real measurement");
    }

    @Test public void scanPayloadRetryResumeAcrossEnginesAndModes() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle payload");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try{
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                for(boolean tun:new boolean[]{false,true}){
                    final java.util.concurrent.atomic.AtomicBoolean paused=new java.util.concurrent.atomic.AtomicBoolean();
                    final java.util.concurrent.atomic.AtomicReference<Runnable> previous=new java.util.concurrent.atomic.AtomicReference<>();
                    ins.runOnMainSync(()->{
                        app.engines.mode(engine);
                        if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                        app.importServers("socks://10.0.2.2:1087#payload-retry\nsocks://10.0.2.2:1081#payload-next");
                    });
                    await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==2,15000,"payload import");
                    ins.runOnMainSync(()->{
                        previous.set(app.listener);
                        app.listener=()->{
                            if(previous.get()!=null)previous.get().run();
                            if(app.state==IglaApp.State.SCANNING&&app.checkpointCount()==1&&paused.compareAndSet(false,true)){
                                app.update(IglaApp.State.STOPPING,"QA payload pause");
                                activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                            }
                        };
                        app.update(IglaApp.State.SCANNING,"QA payload start");
                        activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.SCAN)
                            .putExtra("minimum",0.1).putExtra("maximum_ping",60000L).putExtra("scan_tun",tun).putExtra("scan_delete_bad",false));
                    });
                    await(ins,()->paused.get()&&app.state==IglaApp.State.IDLE,120000,"payload pause");
                    ins.runOnMainSync(()->{
                        app.listener=previous.get();
                        assertEquals(294912L,app.checkpointBytes());assertEquals(1,app.verifiedCount());
                        assertEquals(294912L,app.freshScanResult(0).downloadedBytes);
                        app.restoreScanCheckpoint();assertEquals(294912L,app.checkpointBytes());
                        assertNotNull(app.resumableScan());
                        try{app.beginScan(0.2,60000L,tun,false,true);fail("Changed threshold");}catch(IllegalArgumentException expected){}
                        assertEquals(294912L,app.checkpointBytes());assertEquals(1,app.verifiedCount());
                        app.update(IglaApp.State.SCANNING,"QA payload resume");
                        activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.SCAN)
                            .putExtra("minimum",0.1).putExtra("maximum_ping",60000L).putExtra("scan_tun",tun)
                            .putExtra("scan_delete_bad",false).putExtra("scan_resume",true));
                    });
                    await(ins,()->app.state==IglaApp.State.IDLE,120000,"payload resumed");
                    ins.runOnMainSync(()->{
                        assertEquals(557056L,app.checkpointBytes());assertEquals(2,app.verifiedCount());
                        assertEquals(262144L,app.freshScanResult(1).downloadedBytes);
                        assertNull(app.resumableScan());
                        assertTrue(app.exportProfiles(true).contains("#payload-next"));
                        Log.i("SingleApkQA","SCAN_PAYLOAD_RESUME PASS engine="+engine+" tun="+tun+" bytes=557056");
                        // Model an interrupted reader at the persistence boundary.
                        // Do not manufacture a completed server or double-account.
                        ScanCheckpoint owner=app.scanOwner();
                        ScanPayload interrupted=new ScanPayload();interrupted.accept(8192);
                        app.accountInterruptedPayload(owner,interrupted.seal());
                        app.accountInterruptedPayload(owner,interrupted.seal());
                        assertEquals(565248L,app.checkpointBytes());assertEquals(2,app.checkpointCount());
                        app.restoreScanCheckpoint();assertEquals(565248L,app.checkpointBytes());
                        app.accountInterruptedPayload(owner,8192); // old owner must not mutate new checkpoint
                        assertEquals(565248L,app.checkpointBytes());
                        Log.i("SingleApkQA","SCAN_PAYLOAD_INTERRUPTION PASS engine="+engine+" tun="+tun+" bytes=565248");
                    });
                }
            }
        }finally{ins.runOnMainSync(()->{
            if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
            activity.finish();
        });}
    }

    @Test public void scanNetworkChangeInvalidatesCheckpoint() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle network checkpoint");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try{
            ins.runOnMainSync(()->{
                app.engines.mode(EngineManager.XRAY);
                if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                app.importServers("socks://10.0.2.2:1082#network-removed\nsocks://10.0.2.2:1081#network-good\nsocks://10.0.2.2:1086#network-pending");
            });
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==3,15000,"network import");
            ins.runOnMainSync(()->{
                try{
                    String current=ScanNetwork.current(app);
                    assertTrue("real ordinary network identity",current.matches("[0-9a-f]{64}"));
                    java.util.List<Profile> original=new java.util.ArrayList<>(app.profiles);
                    app.update(IglaApp.State.SCANNING,"QA network");
                    app.beginScan(0.1,60000L,false,true,false);
                    app.scanMeasured(original,0,new ScanPolicy.Result(ScanPolicy.Verdict.SLOW,50,0.01,"QA",true),true);
                    app.scanMeasured(original,1,new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,20,10,"QA",true),true);
                    app.update(IglaApp.State.IDLE,"QA network pause");
                    assertEquals(1,app.checkpointRemoved());assertEquals(1,app.verifiedCount());
                    android.content.SharedPreferences prefs=app.getSharedPreferences("servers",android.content.Context.MODE_PRIVATE);
                    String raw=prefs.getString(ScanCheckpoint.KEY,"");
                    org.json.JSONObject saved=new org.json.JSONObject(raw);
                    assertEquals(current,saved.getString("network"));
                    // Inject a different previous network fingerprint, not a
                    // change to the real emulator network or a fake current provider.
                    String other=ScanNetwork.fingerprint(123,456L,2);
                    assertNotEquals(current,other);saved.put("network",other);
                    assertTrue(prefs.edit().putString(ScanCheckpoint.KEY,saved.toString()).commit());
                    app.restoreScanCheckpoint();
                    assertTrue(app.checkpointNetworkChanged());assertEquals(0,app.verifiedCount());
                    assertTrue(app.exportProfiles(true).isEmpty());assertTrue(app.freshScanResults().isEmpty());
                    assertNotNull(app.resumableScan());assertEquals(1,app.checkpointRemoved());
                    java.util.List<Profile> remaining=new java.util.ArrayList<>(app.profiles);
                    app.update(IglaApp.State.SCANNING,"QA stale result");
                    try{
                        app.scanMeasured(remaining,1,new ScanPolicy.Result(ScanPolicy.Verdict.SLOW,50,0.01,"QA",true),true);
                        fail("Stale network must not prune a server");
                    }catch(IllegalStateException expected){}
                    assertEquals(2,app.profiles.size());assertEquals(1,app.checkpointRemoved());
                    assertEquals(3,Subscription.decode(prefs.getString("scan_backup","")).size());
                    assertTrue(app.beginScan(0.1,60000L,false,true,true).isEmpty());
                    assertFalse(app.checkpointNetworkChanged());assertEquals(current,app.checkpointNetwork());
                    assertEquals(0,app.checkpointCount());assertEquals(1,app.checkpointRemoved());
                    app.update(IglaApp.State.IDLE,"QA network recheck");
                    Log.i("SingleApkQA","SCAN_NETWORK_INVALIDATION PASS kept=2 removed=1");
                    app.restoreBackup();assertEquals(3,app.profiles.size());assertFalse(app.checkpointScan());
                    Log.i("SingleApkQA","SCAN_NETWORK_BACKUP PASS restored=3");
                }catch(org.json.JSONException e){throw new AssertionError(e);}
            });
        }finally{ins.runOnMainSync(()->{
            if(app.state!=IglaApp.State.IDLE)app.update(IglaApp.State.IDLE,"QA cleanup");
            activity.finish();
        });}
    }

    @Test public void scanCheckpointAfterProcessDeath() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"fresh process idle");
        int oldPid=Integer.parseInt(InstrumentationRegistry.getArguments().getString("old_pid","-1"));
        assertTrue(oldPid>0);assertNotEquals(oldPid,android.os.Process.myPid());
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try{
            ins.runOnMainSync(()->{
                // Assert startup restoration, do not invoke the reload helper.
                assertEquals(2,app.profiles.size());assertEquals(1,app.checkpointRemoved());
                assertEquals(1,app.checkpointCount());assertEquals(1,app.verifiedCount());
                assertTrue(app.hasBackup());assertNotNull(app.resumableScan());assertTrue(app.resumableScan().deleteBad);
                assertFalse(app.exportProfiles().contains("#death-removed"));
                assertTrue(app.exportProfiles(true).contains("#death-first"));
                assertFalse(app.exportProfiles(true).contains("#death-pending"));
                assertEquals(3,Subscription.decode(app.getSharedPreferences("servers",android.content.Context.MODE_PRIVATE)
                    .getString("scan_backup","")).size());
                Log.i("SingleApkQA","SCAN_PROCESS_RESTART PASS pid="+android.os.Process.myPid()+" old_pid="+oldPid+" completed=1 removed=1");
                app.update(IglaApp.State.SCANNING,"QA resume after process death");
                activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.SCAN)
                    .putExtra("minimum",0.1).putExtra("maximum_ping",60000L).putExtra("scan_tun",false)
                    .putExtra("scan_delete_bad",true).putExtra("scan_resume",true));
            });
            await(ins,()->app.state==IglaApp.State.IDLE,120000,"process death resumed scan");
            ins.runOnMainSync(()->{
                assertEquals(2,app.profiles.size());assertEquals(1,app.checkpointRemoved());
                assertEquals(2,app.checkpointCount());assertEquals(2,app.verifiedCount());
                assertNull(app.resumableScan());assertTrue(app.exportProfiles(true).contains("#death-pending"));
                Log.i("SingleApkQA","SCAN_PROCESS_RESUME PASS completed=2 removed=1");
                app.restoreBackup();assertEquals(3,app.profiles.size());assertFalse(app.checkpointScan());
                assertFalse(app.hasBackup());assertEquals(0,app.verifiedCount());
                assertTrue(app.exportProfiles().contains("#death-removed"));
                Log.i("SingleApkQA","SCAN_PROCESS_BACKUP PASS restored=3");
            });
        }finally{ins.runOnMainSync(()->{
            if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
            activity.finish();
        });}
    }

    @Test public void destructiveCheckpointPreservesBackupAcrossResume() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before destructive checkpoint");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try{
            ins.runOnMainSync(()->{
                app.engines.mode(EngineManager.XRAY);
                if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                app.importServers("socks://10.0.2.2:1082#removed-one\nsocks://10.0.2.2:1081#retained\nsocks://10.0.2.2:1086#removed-two");
            });
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==3,15000,"destructive import");
            ins.runOnMainSync(()->{
                java.util.List<Profile> original=new java.util.ArrayList<>(app.profiles);
                app.update(IglaApp.State.SCANNING,"QA destructive");
                app.beginScan(0.1,60000L,false,true,false);
                // Inject completed measurements to exercise real durable
                // list mutation, not flaky timing-based failure conditions.
                app.scanMeasured(original,0,new ScanPolicy.Result(ScanPolicy.Verdict.SLOW,50,0.01,"QA",true),true);
                assertEquals(2,app.profiles.size());assertEquals(1,app.checkpointRemoved());
                app.update(IglaApp.State.IDLE,"QA pause");
                app.restoreScanCheckpoint();
                assertEquals(1,app.checkpointRemoved());assertNotNull(app.resumableScan());assertTrue(app.resumableScan().deleteBad);
                android.content.SharedPreferences prefs=app.getSharedPreferences("servers",android.content.Context.MODE_PRIVATE);
                assertEquals(3,Subscription.decode(prefs.getString("scan_backup","")).size());
                assertEquals(2,Subscription.decode(prefs.getString("profiles","")).size());
                Log.i("SingleApkQA","DESTRUCTIVE_CHECKPOINT_RELOAD PASS removed=1");
                java.util.List<Profile> remaining=new java.util.ArrayList<>(app.profiles);
                app.update(IglaApp.State.SCANNING,"QA second removal");
                app.beginScan(0.1,60000L,false,true,true);
                app.scanMeasured(remaining,1,new ScanPolicy.Result(ScanPolicy.Verdict.HIGH_PING,60001,-1,"QA",true),true);
                app.update(IglaApp.State.IDLE,"QA pause");
                assertEquals(1,app.profiles.size());assertEquals(2,app.checkpointRemoved());
                assertEquals(3,Subscription.decode(prefs.getString("scan_backup","")).size());
                app.restoreScanCheckpoint();
                assertEquals(2,app.checkpointRemoved());assertEquals(0,app.verifiedCount());
                app.update(IglaApp.State.SCANNING,"QA real resume");
                activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.SCAN)
                    .putExtra("minimum",0.1).putExtra("maximum_ping",60000L).putExtra("scan_tun",false)
                    .putExtra("scan_delete_bad",true).putExtra("scan_resume",true));
            });
            await(ins,()->app.state==IglaApp.State.IDLE,120000,"destructive resume");
            ins.runOnMainSync(()->{
                assertEquals(1,app.profiles.size());assertEquals(2,app.checkpointRemoved());assertEquals(1,app.verifiedCount());
                assertTrue(app.exportProfiles(true).contains("#retained"));assertNull(app.resumableScan());
                Log.i("SingleApkQA","DESTRUCTIVE_CHECKPOINT_RESUME PASS removed=2 verified=1");
                app.restoreBackup();assertEquals(3,app.profiles.size());assertEquals(0,app.verifiedCount());
                assertFalse(app.checkpointScan());assertFalse(app.hasBackup());
                Log.i("SingleApkQA","DESTRUCTIVE_CHECKPOINT_BACKUP PASS restored=3");
            });
        }finally{ins.runOnMainSync(()->{
            if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
            activity.finish();
        });}
    }

    @Test public void scanCheckpointPauseReloadAndResume() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before checkpoint");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        AtomicBoolean paused=new AtomicBoolean();
        java.util.concurrent.atomic.AtomicReference<Runnable> listener=new java.util.concurrent.atomic.AtomicReference<>();
        try{
            ins.runOnMainSync(()->{
                app.engines.mode(EngineManager.XRAY);
                if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                app.importServers("socks://10.0.2.2:1081#checkpoint-one\nsocks://10.0.2.2:1086#checkpoint-two");
            });
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==2,15000,"checkpoint import");
            ins.runOnMainSync(()->{
                listener.set(app.listener);
                app.listener=()->{
                    Runnable original=listener.get();if(original!=null)original.run();
                    if(app.state==IglaApp.State.SCANNING&&app.checkpointCount()==1&&paused.compareAndSet(false,true)){
                        app.update(IglaApp.State.STOPPING,"QA pause");
                        activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                    }
                };
                app.update(IglaApp.State.SCANNING,"QA first scan");
                activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.SCAN)
                    .putExtra("minimum",0.1).putExtra("maximum_ping",60000L).putExtra("scan_tun",false).putExtra("scan_delete_bad",false));
            });
            await(ins,()->paused.get()&&app.state==IglaApp.State.IDLE,120000,"pause after first durable measurement");
            ins.runOnMainSync(()->{
                app.listener=listener.get();
                assertEquals(2,app.profiles.size());assertEquals(1,app.checkpointCount());assertEquals(1,app.verifiedCount());
                String export=app.exportProfiles(true);assertTrue(export.contains("checkpoint-one"));assertFalse(export.contains("checkpoint-two"));
                app.scanResults.clear();app.latency.clear();
                app.restoreScanCheckpoint(); // exact production startup reader; not a process kill
                assertEquals(1,app.checkpointCount());assertEquals(1,app.verifiedCount());
                assertEquals(export,app.exportProfiles(true));assertNotNull(app.resumableScan());
                assertNotNull(app.freshScanResult(0));assertNull(app.freshScanResult(1));
                Log.i("SingleApkQA","SCAN_CHECKPOINT_RELOAD PASS completed=1");
                app.update(IglaApp.State.SCANNING,"QA resume");
                activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.SCAN)
                    .putExtra("minimum",0.1).putExtra("maximum_ping",60000L).putExtra("scan_tun",false)
                    .putExtra("scan_delete_bad",false).putExtra("scan_resume",true));
            });
            await(ins,()->app.state==IglaApp.State.IDLE,120000,"resume completed");
            ins.runOnMainSync(()->{
                assertEquals(2,app.profiles.size());assertEquals(2,app.checkpointCount());assertEquals(2,app.verifiedCount());
                assertNull(app.resumableScan());assertTrue(app.exportProfiles(true).contains("checkpoint-two"));
                Log.i("SingleApkQA","SCAN_CHECKPOINT_RESUME PASS completed=2");
            });
        }finally{ins.runOnMainSync(()->{
            app.listener=listener.get();
            if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
            activity.finish();
        });}
    }

    @Test public void batchSpeedAllowsSlowHeadersAndRetriesForBothEngines() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before batch speed");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try {
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}) {
                for(boolean tun:new boolean[]{false,true}) {
                    ins.runOnMainSync(()->{
                        app.engines.mode(engine);
                        if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                        app.importServers("socks://10.0.2.2:1086#slow-response\nsocks://10.0.2.2:1087#retry\nsocks://10.0.2.2:1082#no-speed");
                    });
                    await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==3,15000,"batch speed import");
                    ins.runOnMainSync(()->{
                        app.update(IglaApp.State.SCANNING,"QA speed");
                        activity.startForegroundService(new Intent(activity,TunnelService.class)
                                .setAction(TunnelService.SCAN).putExtra("minimum",0.1)
                                .putExtra("maximum_ping",3000L).putExtra("scan_tun",tun).putExtra("scan_delete_bad",true));
                    });
                    await(ins,()->app.state==IglaApp.State.IDLE,100000,"batch speed finished");
                    ins.runOnMainSync(()->{
                        if(app.profiles.size()!=3) {
                            Log.w("SingleApkQA","BATCH_SCAN_UNEXPECTED_REMOVAL engine="+engine+" tun="+tun+" report="+app.report);
                        }
                        assertEquals("All three profiles must survive; HTTPS worked",3,app.profiles.size());
                        assertEquals(2,app.verifiedCount());
                        assertTrue(app.scanResults.get(0).mbps>0);
                        assertTrue(app.scanResults.get(1).mbps>0);
                        assertTrue(app.scanResults.get(2).speedUnmeasured());
                        assertFalse(app.scanResults.get(2).unsuitable());
                        Log.i("SingleApkQA","BATCH_SPEED_RETRY_KEEP PASS engine="+engine+" tun="+tun);
                    });
                }
            }
        } finally {
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE) activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                else if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                activity.finish();
            });
        }
    }
    @Test public void groupedBatchFinishesGroupBeforeNextEvenAfterRemoval() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before grouped scan");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        java.util.List<String> reports=new java.util.ArrayList<>();
        Runnable[] previous={null};
        boolean[] wrapped={false};
        String[] original={null};
        try {
            ins.runOnMainSync(()->{
                app.engines.mode(EngineManager.XRAY);
                if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                app.importServers("socks://10.0.2.2:1084#Germany\nsocks://10.0.2.2:1081#Japan\nsocks://10.0.2.2:1086#germany");
            });
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==3,15000,"group scan import");
            ins.runOnMainSync(()->{
                original[0]=app.exportProfiles();
                android.widget.ListView list=findList(activity.getWindow().getDecorView());
                assertNotNull(list);
                android.widget.ListAdapter rows=list.getAdapter();
                list.performItemClick(null,1,rows.getItemId(1)); // hide Germany children
                assertEquals(3,rows.getCount());
                previous[0]=app.listener;
                app.listener=()->{
                    if(previous[0]!=null) previous[0].run();
                    if(app.state==IglaApp.State.SCANNING && app.report.startsWith("Проверено ")
                            && (reports.isEmpty() || !reports.get(reports.size()-1).equals(app.report)))
                        reports.add(app.report);
                };
                wrapped[0]=true;
                app.update(IglaApp.State.SCANNING,"QA grouped scan");
                activity.startForegroundService(new Intent(activity,TunnelService.class)
                        .setAction(TunnelService.SCAN).putExtra("minimum",0.1)
                        .putExtra("maximum_ping",3000L).putExtra("scan_tun",false).putExtra("scan_delete_bad",true));
            });
            await(ins,()->app.state==IglaApp.State.IDLE,100000,"grouped scan completed");
            ins.runOnMainSync(()->{
                assertEquals(3,reports.size());
                assertTrue(reports.get(0),reports.get(0).startsWith("Проверено Germany · 1/2 · всего 1/3"));
                assertTrue(reports.get(1),reports.get(1).startsWith("Проверено Germany · 2/2 · всего 2/3"));
                assertTrue(reports.get(2),reports.get(2).startsWith("Проверено Japan · 1/1 · всего 3/3"));
                assertEquals(2,app.profiles.size());
                assertEquals(2,app.verifiedCount());
                android.widget.ListAdapter rows=findList(activity.getWindow().getDecorView()).getAdapter();
                assertEquals("germany",ProfileList.displayName((Profile)rows.getItem(1)));
                assertEquals("Japan",ProfileList.displayName((Profile)rows.getItem(2)));
                app.restoreBackup();
                assertEquals(original[0],app.exportProfiles());
                Log.i("SingleApkQA","GROUP_SCAN_ORDER_DELETE_BACKUP PASS");
            });
        } finally {
            ins.runOnMainSync(()->{
                if(wrapped[0]) app.listener=previous[0];
                if(app.state!=IglaApp.State.IDLE) activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                else if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                activity.finish();
            });
        }
    }

    private static byte[] pbVar(int n){
        java.io.ByteArrayOutputStream b=new java.io.ByteArrayOutputStream();
        while(n>127){b.write((n&127)|128);n>>>=7;}b.write(n);return b.toByteArray();
    }
    private static byte[] pbBytes(int field,byte[] value)throws Exception{
        java.io.ByteArrayOutputStream b=new java.io.ByteArrayOutputStream();
        b.write(pbVar((field<<3)|2));b.write(pbVar(value.length));b.write(value);return b.toByteArray();
    }
    private static byte[] pbInt(int field,int value)throws Exception{
        return pbJoin(pbVar(field<<3),pbVar(value));
    }
    private static byte[] pbJoin(byte[]... parts)throws Exception{
        java.io.ByteArrayOutputStream b=new java.io.ByteArrayOutputStream();
        for(byte[] p:parts)b.write(p);return b.toByteArray();
    }
    private static byte[] pbText(int field,String value)throws Exception{
        return pbBytes(field,value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    private static void writeGeoQa(java.io.File dir)throws Exception{
        dir.mkdirs();
        byte[] ip1=pbJoin(pbBytes(1,new byte[]{10,0,2,2}),pbInt(2,32));
        byte[] ip2=pbJoin(pbBytes(1,new byte[]{(byte)198,51,100,42}),pbInt(2,32));
        byte[] ip3=pbJoin(pbBytes(1,java.net.InetAddress.getByName("2001:db8::42").getAddress()),pbInt(2,128));
        byte[] country=pbJoin(pbText(1,"DE"),pbBytes(2,ip1),pbBytes(2,ip2),pbBytes(2,ip3));
        java.nio.file.Files.write(new java.io.File(dir,"geoip.dat").toPath(),pbBytes(1,country));
        byte[] chosen=pbJoin(pbText(1,"YOUTUBE"),pbBytes(2,pbJoin(pbInt(1,2),pbText(2,"chosen.example"))));
        byte[] ads=pbJoin(pbText(1,"CATEGORY-ADS-ALL"),pbBytes(2,pbJoin(pbInt(1,2),pbText(2,"blocked.example"))));
        java.nio.file.Files.write(new java.io.File(dir,"geosite.dat").toPath(),pbJoin(pbBytes(1,chosen),pbBytes(1,ads)));
        java.nio.file.Files.write(new java.io.File(dir,"geoip-de.json").toPath(),
            "{\"version\":1,\"rules\":[{\"ip_cidr\":[\"10.0.2.2/32\",\"198.51.100.42/32\",\"2001:db8::42/128\"]}]}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        java.nio.file.Files.write(new java.io.File(dir,"geosite-youtube.json").toPath(),
            "{\"version\":1,\"rules\":[{\"domain_suffix\":[\"chosen.example\"]}]}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        java.nio.file.Files.write(new java.io.File(dir,"geosite-category-ads-all.json").toPath(),
            "{\"version\":1,\"rules\":[{\"domain_suffix\":[\"blocked.example\"]}]}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    @Test public void downloadedGeoCatalogThroughRealTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before live geo download");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings old=repo.routing();ConnectionSettings oldConnection=repo.connection();DnsSettings oldDns=repo.dns();
        androidx.work.WorkManager wm=androidx.work.WorkManager.getInstance(app);
        androidx.work.OneTimeWorkRequest request=new androidx.work.OneTimeWorkRequest.Builder(GeoUpdateWorker.class)
            .setConstraints(new androidx.work.Constraints.Builder().setRequiredNetworkType(androidx.work.NetworkType.CONNECTED).build()).build();
        try{
            assertFalse("No synthetic Geo database",new java.io.File(app.getFilesDir(),GeoStore.QA).exists());
            assertFalse("Fresh install required",new java.io.File(app.getFilesDir(),GeoUpdateStore.POINTER).exists());
            assertFalse("No preinstalled legacy geo assets",new java.io.File(app.getFilesDir(),GeoStore.VERSION).exists());
            assertTrue(GeoUpdateWorker.configure(app,24,false,true));
            GeoUpdatePolicy before=GeoUpdateWorker.policy(app);
            assertEquals(0L,before.lastSuccess);
            assertNotNull("Validated ordinary network",GeoUpdateWorker.eligible(app,before));
            // Execute the actual production worker once, without waiting for
            // the OS periodic initial delay. All production network and consent
            // gates still apply; the catalog and every asset are real HTTPS.
            wm.enqueue(request).getResult().get(15,java.util.concurrent.TimeUnit.SECONDS);
            long end=SystemClock.elapsedRealtime()+460000;
            androidx.work.WorkInfo info=null;
            while(SystemClock.elapsedRealtime()<end){
                info=wm.getWorkInfoById(request.getId()).get(5,java.util.concurrent.TimeUnit.SECONDS);
                if(info!=null&&info.getState().isFinished())break;
                SystemClock.sleep(500);
            }
            assertNotNull(info);
            assertEquals("Worker terminal state",androidx.work.WorkInfo.State.SUCCEEDED,info.getState());
            GeoUpdatePolicy after=GeoUpdateWorker.policy(app);
            assertTrue("Actual successful check: "+after.result,after.lastSuccess>0);
            assertEquals("No retry failure",0,after.schedule.failures);
            assertTrue("Next check scheduled",after.schedule.nextAttemptAt>after.lastSuccess);
            assertTrue("Stop further scheduled downloads",GeoUpdateWorker.configure(app,0,true,false));
            GeoStore.Snapshot snapshot=GeoStore.open(app);
            assertFalse(snapshot.qa);assertEquals("binary",snapshot.format());
            assertTrue(snapshot.directory.getName().startsWith("geo-catalog-"));
            java.io.File manifest=new java.io.File(snapshot.directory,GeoUpdateStore.MANIFEST);
            GeoCatalog catalog=GeoCatalog.parse(new String(java.nio.file.Files.readAllBytes(manifest.toPath()),java.nio.charset.StandardCharsets.UTF_8));
            assertEquals(13,catalog.assets.size());
            long bytes=0;
            for(GeoCatalog.Asset asset:catalog.assets.values()){
                java.io.File downloaded=new java.io.File(snapshot.directory,asset.name);
                assertTrue(asset.name,downloaded.length()>0);
                assertEquals(asset.name,asset.hash,GeoStore.hash(downloaded));
                bytes+=downloaded.length();
                Log.i("SingleApkQA","LIVE_GEO_ASSET PASS name="+asset.name+" bytes="+downloaded.length());
            }
            Log.i("SingleApkQA","LIVE_GEO_HTTPS PASS generation="+catalog.generation+" assets=13 bytes="+bytes);
            // Actual data: youtube.com in geosite:youtube; doubleclick.net in
            // category-ads-all. Load the DE IP category as well. Reserved
            // addresses and local fixture isolate user traffic from the Internet.
            repo.saveAll(new ConnectionSettings(1500,18,false),new RoutingSettings(RoutingSettings.Mode.CUSTOM,
                RoutingSettings.Apps.ALL,java.util.Collections.emptyList(),java.util.Collections.emptyList(),
                RoutingSettings.parseRules("block geosite category-ads-all\nproxy geosite youtube\ndirect geoip de\ndirect ip 198.51.100.42\ndirect ip 2001:db8::42\ndirect ip 10.0.2.2"),
                false,java.util.Collections.emptyList()),DnsSettings.defaults());
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:1081#live-geo");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"live geo import");
                ins.runOnMainSync(()->{
                    app.select(0);app.update(IglaApp.State.STARTING,"QA live geo");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE||app.state==IglaApp.State.IDLE,60000,"live geo connected "+engine);
                assertEquals("live geo connect "+engine+" · "+app.detail,IglaApp.State.ACTIVE,app.state);
                Network vpn=new TunTraffic(app,()->false).awaitVpn();
                assertVpnNetwork(app,vpn);
                String tag=engine.equals(EngineManager.XRAY)?"xray":"sing";
                assertGeoResponse(app,vpn,"10.0.2.2",18080,"ordinary.example","/geo-live-"+tag+"-direct","DIRECT_OK");
                assertGeoResponse(app,vpn,"198.51.100.42",80,"www.youtube.com","/geo-live-"+tag+"-v4","GEO_PROXY_OK");
                assertGeoResponse(app,vpn,"2001:db8::42",80,"www.youtube.com","/geo-live-"+tag+"-v6","GEO_PROXY_OK");
                for(int attempt=0;attempt<2;attempt++){
                    assertVpnNetwork(app,vpn);
                    boolean blocked=false;
                    try{blocked=!routingHttp(vpn,"10.0.2.2",18081,"doubleclick.net","/geo-live-"+tag+"-blocked").contains("DIRECT_OK");}
                    catch(java.io.IOException expected){blocked=true;}
                    assertTrue("Downloaded ads category blocks local fixture",blocked);
                }
                assertVpnNetwork(app,vpn);
                Log.i("SingleApkQA","LIVE_GEO_NATIVE PASS engine="+engine+" generation="+catalog.generation);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,30000,"live geo disconnected");
            }
        }finally{
            wm.cancelWorkById(request.getId());
            GeoUpdateWorker.configure(app,0,true,false);
            repo.saveAll(oldConnection,old,oldDns);
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }
    @Test public void geoRulesThroughRealTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before geo rules");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings old=repo.routing();ConnectionSettings oldConnection=repo.connection();DnsSettings oldDns=repo.dns();
        java.io.File dir=new java.io.File(app.getFilesDir(),GeoStore.QA);
        try{
            writeGeoQa(dir);
            repo.saveAll(new ConnectionSettings(1500,18,false),new RoutingSettings(RoutingSettings.Mode.CUSTOM,
                RoutingSettings.Apps.ALL,java.util.Collections.emptyList(),java.util.Collections.emptyList(),
                RoutingSettings.parseRules("block geosite category-ads-all\nproxy geosite youtube\ndirect geoip de"),false,java.util.Collections.emptyList()),DnsSettings.defaults());
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:1081#geo");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"geo import");
                ins.runOnMainSync(()->{
                    app.select(0);app.update(IglaApp.State.STARTING,"QA geo");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE||app.state==IglaApp.State.IDLE,60000,"geo connected "+engine);
                assertEquals("geo connect "+engine+" · "+app.detail,IglaApp.State.ACTIVE,app.state);
                Network vpn=new TunTraffic(app,()->false).awaitVpn();
                assertVpnNetwork(app,vpn);
                Log.i("SingleApkQA","GEO_BOUND_TUN engine="+engine+" network="+vpn);
                String tag=engine.equals(EngineManager.XRAY)?"xray":"sing";
                assertGeoResponse(app,vpn,"10.0.2.2",18080,"direct.example","/geo-"+tag+"-direct","DIRECT_OK");
                assertGeoResponse(app,vpn,"198.51.100.42",80,"chosen.example","/geo-"+tag+"-v4","GEO_PROXY_OK");
                assertGeoResponse(app,vpn,"2001:db8::42",80,"chosen.example","/geo-"+tag+"-v6","GEO_PROXY_OK");
                for(int attempt=0;attempt<2;attempt++){
                    assertVpnNetwork(app,vpn);
                    boolean nonMatching=false;
                    try{nonMatching=!routingHttp(vpn,"198.51.100.42",80,"not-chosen.example","/geo-"+tag+"-nonmatch").contains("GEO_PROXY_OK");}
                    catch(java.io.IOException expected){nonMatching=true;}
                    assertTrue("nonmatching geosite must not use proxy",nonMatching);
                    assertVpnNetwork(app,vpn);
                    boolean blocked=false;
                    try{blocked=!routingHttp(vpn,"10.0.2.2",18081,"blocked.example","/geo-"+tag+"-blocked").contains("DIRECT_OK");}
                    catch(java.io.IOException expected){blocked=true;}
                    assertTrue("geosite blocked",blocked);
                }
                assertVpnNetwork(app,vpn);
                Log.i("SingleApkQA","GEO_RULE_TUN PASS engine="+engine);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,30000,"geo disconnected");
            }
        }finally{
            repo.saveAll(oldConnection,old,oldDns);
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
            java.io.File[] files=dir.listFiles();if(files!=null)for(java.io.File file:files)file.delete();dir.delete();
        }
    }

    @Test public void routingDirectProxyBlockThroughRealTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before routing");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings old=repo.routing();
        ConnectionSettings oldConnection=repo.connection();
        try {
            repo.saveConnection(new ConnectionSettings(1360,45,true,true,60,15,true,false));
            repo.saveRouting(new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,
                java.util.Collections.emptyList(),java.util.Collections.emptyList(),
                RoutingSettings.parseRules("block port 18081\nproxy domain chosen.example\ndirect ip 10.0.2.2\ndirect ip 198.51.100.42"),false,java.util.Collections.emptyList()));
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}) {
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:1081#routing");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"routing import");
                ins.runOnMainSync(()->{
                    app.select(0); app.update(IglaApp.State.STARTING,"QA routing");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE,60000,"routing connected");
                Network vpn=new TunTraffic(app,()->false).awaitVpn();
                assertVpnNetwork(app,vpn);
                android.net.LinkProperties link=app.getSystemService(ConnectivityManager.class).getLinkProperties(vpn);
                assertNotNull(link);assertEquals("custom VPN MTU",1360,link.getMtu());
                Log.i("SingleApkQA","CONNECTION_CUSTOM_MTU PASS engine="+engine);
                assertTrue("direct fixture",routingHttp(vpn,"10.0.2.2",18080,"direct.example","/direct").contains("DIRECT_OK"));
                assertTrue("domain proxy fixture",routingHttp(vpn,"198.51.100.42",80,"chosen.example","/sample").contains("200 OK"));
                assertTrue("IPv6 proxy baseline",routingHttp(vpn,"2001:db8::42",80,"chosen.example","/sample").contains("200 OK"));
                assertTrue("UDP direct baseline",udpEcho(vpn));
                Log.i("SingleApkQA","NETWORK_POLICY_BASELINE PASS engine="+engine);
                // A non-matching host on the reserved destination must not be proxied.
                boolean nonMatching=false;
                try {nonMatching=!routingHttp(vpn,"198.51.100.42",80,"not-chosen.example","/sample").contains("200 OK");}
                catch(java.io.IOException expected) {nonMatching=true;}
                assertTrue("domain match must override IP direct",nonMatching);
                boolean blocked=false;
                try {blocked=!routingHttp(vpn,"10.0.2.2",18081,"blocked.example","/direct").contains("DIRECT_OK");}
                catch(java.io.IOException expected) {blocked=true;}
                assertTrue("blocked port must not connect",blocked);
                Log.i("SingleApkQA","ROUTING_PROXY_DIRECT_BLOCK PASS engine="+engine);
                Log.i("SingleApkQA","CONNECTION_TCP_OPTIONS_CONNECT PASS engine="+engine);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,30000,"routing disconnected");
            }
        } finally {
            repo.saveRouting(old);
            repo.saveConnection(oldConnection);
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE) activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                else if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                activity.finish();
            });
        }
    }
    private static boolean udpEcho(Network network) throws java.io.IOException {
        try(java.net.DatagramSocket socket=new java.net.DatagramSocket(null)) {
            network.bindSocket(socket);
            socket.connect(java.net.InetAddress.getByName("10.0.2.2"),18082);
            socket.setSoTimeout(4500);
            byte[] message="IGLA-QA-UDP".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            socket.send(new java.net.DatagramPacket(message,message.length));
            byte[] buffer=new byte[128];
            java.net.DatagramPacket packet=new java.net.DatagramPacket(buffer,buffer.length);
            socket.receive(packet);
            return new String(buffer,0,packet.getLength(),java.nio.charset.StandardCharsets.US_ASCII).equals("IGLA-QA-UDP");
        } catch(java.net.SocketTimeoutException|java.net.PortUnreachableException blocked) {return false;}
    }
    /** Small end-to-end routing oracle, distinct from throughput measurement. */
    private static void assertGeoResponse(IglaApp app,Network vpn,String ip,int port,String host,String path,String body)throws Exception {
        java.io.IOException last=null;
        for(int attempt=1;attempt<=3;attempt++){
            assertVpnNetwork(app,vpn);
            try{
                String response=routingHttp(vpn,ip,port,host,path);
                assertTrue(path+" HTTP 200",response.startsWith("HTTP/1.1 200 OK"));
                assertTrue(path+" expected body "+body,response.endsWith("\r\n\r\n"+body));
                assertVpnNetwork(app,vpn);
                Log.i("SingleApkQA","GEO_HTTP_PASS path="+path+" attempt="+attempt);
                return;
            }catch(java.net.SocketException|java.net.SocketTimeoutException e){
                last=e;
                Log.w("SingleApkQA","GEO_HTTP_TRANSPORT_FAIL path="+path+" attempt="+attempt+" type="+e.getClass().getSimpleName());
                if(attempt<3)Thread.sleep(600);
            }
        }
        throw new AssertionError("Geo routing failed after three VPN-bound requests: "+path,last);
    }
    private static void assertVpnNetwork(IglaApp app,Network network) {
        android.net.NetworkCapabilities caps=app.getSystemService(android.net.ConnectivityManager.class).getNetworkCapabilities(network);
        assertNotNull("VPN capabilities",caps);
        assertTrue("explicit QA network must be VPN",caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN));
    }
    private static String routingHttp(Network network,String ip,int port,String host,String path) throws java.io.IOException {
        try(java.net.Socket s=new java.net.Socket()) {
            // An unbound Java socket can use the emulator's ordinary network
            // during a VPN transition even when a previous bound probe succeeded.
            // Keep the entire routing oracle on the actual VPN network.
            try { network.bindSocket(s); }
            catch(java.io.IOException e){throw new AssertionError("Could not bind routing probe to VPN",e);}
            s.connect(new java.net.InetSocketAddress(ip,port),5000); s.setSoTimeout(5000);
            s.getOutputStream().write(("GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n").getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            java.io.ByteArrayOutputStream response=new java.io.ByteArrayOutputStream();
            byte[] buf=new byte[1024];
            while(response.size()<4096) {
                int n=s.getInputStream().read(buf,0,Math.min(buf.length,4096-response.size()));
                if(n<0) break;
                response.write(buf,0,n);
                String partial=response.toString("US-ASCII");
                if(partial.endsWith("\r\n\r\nDIRECT_OK")||partial.endsWith("\r\n\r\nGEO_PROXY_OK")||
                    partial.contains("200 OK")&&path.equals("/sample")) break;
            }
            return response.toString("US-ASCII");
        }
    }

    @Test public void splitDnsAndHostsThroughRealTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before DNS");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings oldRoute=repo.routing();DnsSettings oldDns=repo.dns();
        ConnectionSettings oldConnection=repo.connection();
        try {
            repo.saveRouting(new RoutingSettings(RoutingSettings.Mode.SELECTED,RoutingSettings.Apps.ALL,
                java.util.Arrays.asList("chosen.example"),java.util.Collections.emptyList(),java.util.Collections.emptyList(),false,java.util.Collections.emptyList()));
            repo.saveDns(new DnsSettings(true,true,false,"tcp://198.51.100.53:53","tcp://10.0.2.2:15353",
                DnsSettings.Strategy.IPV4,"static.example 192.0.2.44"));
            repo.saveConnection(new ConnectionSettings(1500,18,false,false,60,15,false,false,false,false,ConnectionSettings.IpMode.IPV4,false));
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}) {
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:1081#dns");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"dns import");
                ins.runOnMainSync(()->{
                    app.select(0);app.update(IglaApp.State.STARTING,"QA DNS");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE || app.state==IglaApp.State.IDLE,45000,"DNS connected "+engine);
                assertEquals("DNS connect "+engine+" · "+app.detail,IglaApp.State.ACTIVE,app.state);
                android.net.Network network=new TunTraffic(app,()->false).awaitVpn();
                assertVpnNetwork(app,network);
                android.net.ConnectivityManager cm=app.getSystemService(android.net.ConnectivityManager.class);
                android.net.LinkProperties lp=cm.getLinkProperties(network);
                assertNotNull("VPN link properties",lp);
                assertFalse("VPN DNS address",lp.getDnsServers().isEmpty());
                java.net.InetAddress resolver=lp.getDnsServers().get(0);
                if(engine.equals(EngineManager.XRAY))assertEquals(DnsManager.XRAY_TUN_DNS,resolver.getHostAddress());
                Log.i("SingleApkQA","DNS_BOUND_TUN engine="+engine+" resolver="+resolver.getHostAddress());
                for(boolean tcp:new boolean[]{false,true}) {
                    assertDns(network,resolver,"chosen.example",71,tcp);
                    assertDns(network,resolver,"other.example",72,tcp);
                    assertDns(network,resolver,"static.example",44,tcp);
                }
                Log.i("SingleApkQA","DNS_SPLIT_HOSTS PASS engine="+engine);
                assertFalse("non-DNS UDP must be blocked",udpEcho(network));
                assertTrue("IPv4 proxy still works",routingHttp(network,"198.51.100.42",80,"chosen.example","/sample").contains("200 OK"));
                boolean ipv6Blocked=false;
                try {ipv6Blocked=!routingHttp(network,"2001:db8::42",80,"chosen.example","/sample").contains("200 OK");}
                catch(java.io.IOException expected){ipv6Blocked=true;}
                assertTrue("IPv6 must be blocked in IPv4 mode",ipv6Blocked);
                assertTrue("IPv4 default route retained",lp.getRoutes().stream().anyMatch(route->route.isDefaultRoute()&&route.getDestination().getAddress() instanceof java.net.Inet4Address));
                assertTrue("IPv6 default route retained",lp.getRoutes().stream().anyMatch(route->route.isDefaultRoute()&&route.getDestination().getAddress() instanceof java.net.Inet6Address));
                Log.i("SingleApkQA","NETWORK_IPV4_UDP_POLICY PASS engine="+engine);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,30000,"dns disconnected");
            }
        }finally {
            repo.saveConnection(oldConnection);
            repo.saveDns(DnsSettings.defaults());repo.saveRouting(oldRoute);repo.saveDns(oldDns);
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                else if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                activity.finish();
            });
        }
    }
    @Test public void domainStrategyAndGeoSplitDnsThroughRealTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before strategy DNS");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings oldRoute=repo.routing();DnsSettings oldDns=repo.dns();ConnectionSettings oldConnection=repo.connection();
        java.io.File dir=new java.io.File(app.getFilesDir(),GeoStore.QA);
        try {
            writeGeoQa(dir);
            for(RoutingSettings.DomainStrategy strategy:new RoutingSettings.DomainStrategy[]{
                    RoutingSettings.DomainStrategy.IP_IF_NON_MATCH,RoutingSettings.DomainStrategy.IP_ON_DEMAND,RoutingSettings.DomainStrategy.SING_RESOLVE}) {
                String engine=strategy==RoutingSettings.DomainStrategy.SING_RESOLVE?EngineManager.SING:EngineManager.XRAY;
                String tag=strategy==RoutingSettings.DomainStrategy.IP_IF_NON_MATCH?"ifnonmatch":
                    strategy==RoutingSettings.DomainStrategy.IP_ON_DEMAND?"ondemand":"resolve";
                RoutingSettings route=new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,
                    java.util.Collections.emptyList(),java.util.Collections.emptyList(),
                    RoutingSettings.parseRules("block geosite category-ads-all\nproxy exact "+tag+".chosen.example\ndirect geosite youtube\ndirect geoip de"),
                    false,java.util.Collections.emptyList(),strategy);
                DnsSettings dns=new DnsSettings(true,true,false,"tcp://198.51.100.53:53","tcp://10.0.2.2:15353",
                    DnsSettings.Strategy.IPV4,"static."+tag+".example 192.0.2.44");
                repo.saveAll(new ConnectionSettings(1500,18,false),route,dns);
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:1081#strategy-dns");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"strategy import");
                ins.runOnMainSync(()->{
                    app.select(0);app.update(IglaApp.State.STARTING,"QA strategy DNS");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE||app.state==IglaApp.State.IDLE,60000,"strategy connected "+tag);
                assertEquals("strategy connect "+tag+" · "+app.detail,IglaApp.State.ACTIVE,app.state);
                Network vpn=new TunTraffic(app,()->false).awaitVpn();
                assertVpnNetwork(app,vpn);
                android.net.LinkProperties lp=app.getSystemService(ConnectivityManager.class).getLinkProperties(vpn);
                assertNotNull(lp);assertFalse(lp.getDnsServers().isEmpty());
                java.net.InetAddress resolver=lp.getDnsServers().get(0);
                for(boolean tcp:new boolean[]{false,true}){
                    assertDns(vpn,resolver,tag+".chosen.example",71,tcp);
                    assertDns(vpn,resolver,"direct."+tag+".chosen.example",72,tcp);
                    assertDns(vpn,resolver,"unknown."+tag+".example",71,tcp);
                    assertDns(vpn,resolver,"static."+tag+".example",44,tcp);
                    assertDns(vpn,resolver,tag+".blocked.example",-1,tcp);
                }
                Log.i("SingleApkQA","STRATEGY_GEO_DNS PASS strategy="+strategy+" engine="+engine);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,30000,"strategy disconnected");
            }
        }finally{
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
            await(ins,()->app.state==IglaApp.State.IDLE,30000,"strategy cleanup");
            repo.saveAll(oldConnection,oldRoute,oldDns);
            java.io.File[] files=dir.listFiles();if(files!=null)for(java.io.File file:files)file.delete();dir.delete();
        }
    }

    // D04: exercise native resolution rather than only testing generated JSON
    // or DNS server selection. All addresses and names are local QA fixtures.
    @Test public void domainResolutionMatrixThroughRealTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before resolution matrix");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RoutingSettings oldRoute=repo.routing();DnsSettings oldDns=repo.dns();ConnectionSettings oldConnection=repo.connection();
        java.io.File dir=new java.io.File(app.getFilesDir(),GeoStore.QA);
        try{
            writeGeoQa(dir);
            byte[] blocked4=pbJoin(pbBytes(1,new byte[]{(byte)192,0,2,71}),pbInt(2,32));
            byte[] blocked6=pbJoin(pbBytes(1,java.net.InetAddress.getByName("2001:db8::71").getAddress()),pbInt(2,128));
            byte[] category=pbJoin(pbText(1,"US"),pbBytes(2,blocked4),pbBytes(2,blocked6));
            java.nio.file.Files.write(new java.io.File(dir,"geoip.dat").toPath(),pbBytes(1,category),java.nio.file.StandardOpenOption.APPEND);
            java.nio.file.Files.write(new java.io.File(dir,"geoip-us.json").toPath(),
                "{\"version\":1,\"rules\":[{\"ip_cidr\":[\"192.0.2.71/32\",\"2001:db8::71/128\"]}]}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            for(RoutingSettings.DomainStrategy strategy:RoutingSettings.DomainStrategy.values()){
                boolean sing=strategy==RoutingSettings.DomainStrategy.SING_RESOLVE;
                String engine=sing?EngineManager.SING:EngineManager.XRAY;
                String tag=strategy==RoutingSettings.DomainStrategy.AS_IS?"asis":
                    strategy==RoutingSettings.DomainStrategy.IP_IF_NON_MATCH?"ifnonmatch":
                    strategy==RoutingSettings.DomainStrategy.IP_ON_DEMAND?"ondemand":"resolve";
                RoutingSettings route=new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,
                    java.util.Collections.emptyList(),java.util.Collections.emptyList(),
                    RoutingSettings.parseRules("block geoip us\nproxy exact priority."+tag+".matrix.example"),false,java.util.Collections.emptyList(),strategy);
                // No domestic resolver: a failure must never switch to direct DNS.
                DnsSettings dns=new DnsSettings(true,false,false,"tcp://198.51.100.53:53","tcp://10.0.2.2:15353",DnsSettings.Strategy.AUTO,"");
                repo.saveAll(new ConnectionSettings(1500,18,false),route,dns);
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:1081#resolution-matrix");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"matrix import");
                ins.runOnMainSync(()->{
                    app.select(0);app.update(IglaApp.State.STARTING,"QA resolution matrix");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE||app.state==IglaApp.State.IDLE,60000,"matrix connected "+tag);
                assertEquals("matrix connect "+tag+" · "+app.detail,IglaApp.State.ACTIVE,app.state);
                Network vpn=new TunTraffic(app,()->false).awaitVpn();
                assertVpnNetwork(app,vpn);
                android.net.LinkProperties lp=app.getSystemService(android.net.ConnectivityManager.class).getLinkProperties(vpn);
                assertNotNull(lp);assertFalse(lp.getDnsServers().isEmpty());
                java.net.InetAddress resolver=lp.getDnsServers().get(0);
                String suffix="."+tag+".matrix.example";
                for(int qtype:new int[]{1,28}){
                    assertMatrixDns(vpn,resolver,"multi"+suffix,qtype,false,false);
                    assertMatrixDns(vpn,resolver,"nx"+suffix,qtype,true,false);
                }
                // Independent positive/negative data path oracles for actual
                // IPv4 and IPv6 destinations, regardless of sniff semantics.
                assertGeoResponse(app,vpn,"192.0.2.90",80,"192.0.2.90","/matrix-"+tag+"-literal-v4","GEO_PROXY_OK");
                assertGeoResponse(app,vpn,"2001:db8::90",80,"[2001:db8::90]","/matrix-"+tag+"-literal-v6","GEO_PROXY_OK");
                assertMatrixBlocked(app,vpn,"192.0.2.71","192.0.2.71","/matrix-"+tag+"-blocked-v4");
                assertMatrixBlocked(app,vpn,"2001:db8::71","[2001:db8::71]","/matrix-"+tag+"-blocked-v6");
                // Destination is NOT in the blocked GeoIP set. Its sniffed
                // host resolves to two IPs, one in the blocked category.
                // Xray's two passes have deliberately different precedence.
                if(!sing){
                    if(strategy==RoutingSettings.DomainStrategy.AS_IS)
                        assertGeoResponse(app,vpn,"198.51.100.42",80,"hit"+suffix,"/matrix-"+tag+"-hit","GEO_PROXY_OK");
                    else assertMatrixBlocked(app,vpn,"198.51.100.42","hit"+suffix,"/matrix-"+tag+"-hit");
                    if(strategy==RoutingSettings.DomainStrategy.IP_ON_DEMAND)
                        assertMatrixBlocked(app,vpn,"198.51.100.42","priority"+suffix,"/matrix-"+tag+"-priority");
                    else assertGeoResponse(app,vpn,"198.51.100.42",80,"priority"+suffix,"/matrix-"+tag+"-priority","GEO_PROXY_OK");
                }
                // sing-box Resolve is not claimed to resolve a sniffed name
                // in place of a literal destination. Require its real-IP
                // routing above and record native DNS behavior separately.
                assertGeoResponse(app,vpn,"198.51.100.42",80,"miss"+suffix,"/matrix-"+tag+"-miss","GEO_PROXY_OK");
                if(strategy==RoutingSettings.DomainStrategy.IP_ON_DEMAND||sing){
                    assertMatrixDns(vpn,resolver,"timeout"+suffix,1,true,true);
                    assertMatrixDns(vpn,resolver,"multi"+suffix,1,false,false);
                }
                assertVpnNetwork(app,vpn);
                Log.i("SingleApkQA","DOMAIN_RESOLUTION_MATRIX PASS strategy="+strategy+" engine="+engine);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,30000,"matrix disconnected");
            }
        }finally{
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
            await(ins,()->app.state==IglaApp.State.IDLE,30000,"matrix cleanup");
            repo.saveAll(oldConnection,oldRoute,oldDns);
            java.io.File[] files=dir.listFiles();if(files!=null)for(java.io.File file:files)file.delete();dir.delete();
        }
    }

    private static void assertMatrixBlocked(IglaApp app,Network vpn,String ip,String host,String path)throws Exception{
        for(int i=0;i<2;i++){
            assertVpnNetwork(app,vpn);
            try{
                String response=routingHttp(vpn,ip,80,host,path);
                assertFalse("blocked route reached proxy "+path,response.contains("GEO_PROXY_OK"));
            }catch(java.io.IOException expected){Log.i("SingleApkQA","MATRIX_BLOCK_TRANSPORT path="+path+" type="+expected.getClass().getSimpleName());}
            assertVpnNetwork(app,vpn);
        }
        Log.i("SingleApkQA","MATRIX_BLOCK PASS path="+path);
    }

    private static void skipDnsName(java.nio.ByteBuffer b){
        for(int labels=0;labels<128;labels++){
            int length=b.get()&255;
            if(length==0)return;
            if((length&192)==192){b.get();return;}
            if(length>63)throw new IllegalArgumentException("Invalid DNS name");
            b.position(b.position()+length);
        }
        throw new IllegalArgumentException("DNS name too long");
    }

    private static void assertMatrixDns(Network vpn,java.net.InetAddress resolver,String name,int qtype,boolean negative,boolean timeout)throws Exception{
        java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();
        java.io.DataOutputStream q=new java.io.DataOutputStream(bytes);
        q.writeShort(0x5678);q.writeShort(0x0100);q.writeShort(1);q.writeShort(0);q.writeShort(0);q.writeShort(0);
        for(String label:name.split("\\.")){q.writeByte(label.length());q.writeBytes(label);}
        q.writeByte(0);q.writeShort(qtype);q.writeShort(1);
        byte[] query=bytes.toByteArray(),response=null;
        java.io.IOException last=null;
        for(int attempt=0;attempt<(timeout?1:3);attempt++){
            try(java.net.Socket socket=vpn.getSocketFactory().createSocket()){
                socket.connect(new java.net.InetSocketAddress(resolver,53),5000);
                socket.setSoTimeout(timeout?5000:10000);
                java.io.DataOutputStream out=new java.io.DataOutputStream(socket.getOutputStream());
                out.writeShort(query.length);out.write(query);out.flush();
                java.io.DataInputStream in=new java.io.DataInputStream(socket.getInputStream());
                int len=in.readUnsignedShort();
                assertTrue("DNS response length",len>=12&&len<=4096);
                response=new byte[len];in.readFully(response);break;
            }catch(java.io.IOException e){response=null;last=e;if(!timeout&&attempt<2)Thread.sleep(400);}
        }
        if(response==null){
            if(!timeout)throw new AssertionError("DNS matrix no response "+name,last);
            Log.i("SingleApkQA","MATRIX_DNS_NO_POSITIVE name="+name+" type="+qtype+" transport="+(last==null?"unknown":last.getClass().getSimpleName()));
            return;
        }
        java.nio.ByteBuffer b=java.nio.ByteBuffer.wrap(response);
        assertEquals(0x5678,b.getShort()&65535);
        int flags=b.getShort()&65535,rcode=flags&15;
        assertTrue("DNS response QR",(flags&0x8000)!=0);
        int questions=b.getShort()&65535,answers=b.getShort()&65535;b.getShort();b.getShort();
        for(int i=0;i<questions;i++){skipDnsName(b);b.getShort();b.getShort();}
        java.util.Set<java.net.InetAddress> found=new java.util.HashSet<>();
        for(int i=0;i<answers;i++){
            skipDnsName(b);int type=b.getShort()&65535,cls=b.getShort()&65535;b.getInt();int len=b.getShort()&65535;
            byte[] value=new byte[len];b.get(value);
            if(type==qtype&&cls==1&&len==(qtype==1?4:16))found.add(java.net.InetAddress.getByAddress(value));
        }
        if(negative){
            assertTrue("negative DNS RCODE "+rcode,rcode==0||rcode==2||rcode==3||rcode==5);
            assertTrue("negative DNS must not fabricate a positive "+name,found.isEmpty());
            Log.i("SingleApkQA","MATRIX_DNS_NO_POSITIVE name="+name+" type="+qtype+" rcode="+rcode);
        }else{
            assertEquals("DNS success "+name,0,rcode);
            java.util.Set<java.net.InetAddress> expected=new java.util.HashSet<>();
            for(int n:new int[]{90,71})expected.add(java.net.InetAddress.getByName((qtype==1?"192.0.2.":"2001:db8::")+n));
            assertEquals("all returned addresses "+name+" type="+qtype,expected,found);
            Log.i("SingleApkQA","MATRIX_DNS_MULTI PASS name="+name+" type="+qtype+" count="+found.size());
        }
    }

    private static void assertDns(android.net.Network network,java.net.InetAddress resolver,String name,int lastOctet,boolean tcp) throws Exception {
        java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();
        java.io.DataOutputStream q=new java.io.DataOutputStream(bytes);
        q.writeShort(0x1234);q.writeShort(0x0100);q.writeShort(1);q.writeShort(0);q.writeShort(0);q.writeShort(0);
        for(String label:name.split("\\.")){q.writeByte(label.length());q.writeBytes(label);}q.writeByte(0);q.writeShort(1);q.writeShort(1);
        byte[] query=bytes.toByteArray();
        byte[] buf;
        int length;
        if(tcp) {
            try(java.net.Socket socket=network.getSocketFactory().createSocket()) {
                socket.connect(new java.net.InetSocketAddress(resolver,53),5000);socket.setSoTimeout(10000);
                java.io.DataOutputStream out=new java.io.DataOutputStream(socket.getOutputStream());
                out.writeShort(query.length);out.write(query);out.flush();
                java.io.DataInputStream in=new java.io.DataInputStream(socket.getInputStream());
                length=in.readUnsignedShort();
                assertTrue("DNS TCP response size",length>=12&&length<=4096);
                buf=new byte[length];in.readFully(buf);
            }
        } else {
            try(java.net.DatagramSocket socket=new java.net.DatagramSocket(null)) {
                network.bindSocket(socket);
                socket.connect(resolver,53);socket.setSoTimeout(4000);
                buf=new byte[4096];java.net.DatagramPacket packet=new java.net.DatagramPacket(buf,buf.length);
                // DNS over UDP is lossy: retry the same query on the same
                // bound VPN socket; every answer must still match the oracle.
                for(int attempt=0;;attempt++){
                    socket.send(new java.net.DatagramPacket(query,query.length));
                    try{socket.receive(packet);break;}
                    catch(java.net.SocketTimeoutException timeout){
                        Log.w("SingleApkQA","DNS_UDP_TIMEOUT name="+name+" attempt="+(attempt+1));
                        if(attempt>=2)throw timeout;
                    }
                }
                length=packet.getLength();
            }
        }
        String context=name+" via "+(tcp?"TCP":"UDP");
        assertTrue(context+" header length="+length,length>=12);
        assertEquals(context+" ID high",0x12,buf[0]&255);assertEquals(context+" ID low",0x34,buf[1]&255);
        assertTrue(context+" response bit",(buf[2]&128)!=0);
        int rcode=buf[3]&15, answers=((buf[6]&255)*256+(buf[7]&255));
        Log.i("SingleApkQA","DNS_ANSWER "+context+" rcode="+rcode+" answers="+answers+" bytes="+length);
        if(lastOctet<0){
            assertTrue(context+" blocked RCODE="+rcode,rcode==3||rcode==5);
            assertEquals(context+" blocked answers",0,answers);
            return;
        }
        assertEquals(context+" RCODE",0,rcode);
        assertTrue(context+" DNS answer present",answers>0);
        assertTrue(context+" answer length="+length,length>=query.length+16);
        boolean found=false;
        for(int i=12;i+3<length;i++)if((buf[i]&255)==192 && (buf[i+1]&255)==0 && (buf[i+2]&255)==2 && (buf[i+3]&255)==lastOctet)found=true;
        assertTrue(context+" expected 192.0.2."+lastOctet,found);
    }

    @Test public void speedInsideMainUidWithoutHelper() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        assertTrue(BuildConfig.DUAL_ENGINE);
        assertTrue(BuildConfig.SINGLE_APK_TUN);
        try {
            app.getPackageManager().getPackageInfo("pro.igla.tunspeed",0);
            fail("helper must not be installed");
        } catch(android.content.pm.PackageManager.NameNotFoundException expected) {}
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try {
            ins.runOnMainSync(()->{
                app.engines.mode(EngineManager.XRAY);
                if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                app.importServers("socks://10.0.2.2:1081#QA-A\nsocks://10.0.2.2:1082#QA-B");
            });
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==2,15000,"import");
            ins.runOnMainSync(()->{
                app.select(0); app.update(IglaApp.State.STARTING,"QA");
                activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
            });
            await(ins,()->app.state==IglaApp.State.ACTIVE&&app.active==0,45000,"Xray connected");
            ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
            Network n=cm.getActiveNetwork();
            NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
            assertNotNull(caps); assertTrue("main UID must be routed into TUN",caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
            await(ins,()->!app.speedChecking&&app.connectedSpeeds.get(0)!=null,22000,"same UID TUN speed");
            ins.runOnMainSync(()->Log.i("SingleApkQA","SAME_UID_TUN_SPEED PASS mbps="+app.connectedSpeeds.get(0)));
            ins.runOnMainSync(()->{
                app.select(1); app.update(IglaApp.State.SWITCHING,"QA switch");
                activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.SWITCH));
            });
            await(ins,()->app.state==IglaApp.State.ACTIVE&&app.active==1,45000,"switch");
            ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
            await(ins,()->app.state==IglaApp.State.IDLE,10000,"disconnect");
            Log.i("SingleApkQA","ONE_APK_NO_HELPER PASS");
        } finally {
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)
                    activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }
    @Test public void balancedConnectionSkipsDeadCandidateThroughRealTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        MainActivity activity=(MainActivity)ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        BalanceSettings old=repo.balance();RecoverySettings oldRecovery=repo.recovery();
        ConnectionSettings oldConnection=repo.connection();RoutingSettings oldRouting=repo.routing();DnsSettings oldDns=repo.dns();
        try{
            await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before balance UI");
            java.util.concurrent.atomic.AtomicReference<android.app.Dialog> dialog=new java.util.concurrent.atomic.AtomicReference<>();
            ins.runOnMainSync(()->dialog.set(activity.showSettings(6)));
            ins.waitForIdleSync();
            ins.runOnMainSync(()->{
                android.view.View root=dialog.get().getWindow().getDecorView();
                ((android.widget.Spinner)root.findViewWithTag("settings-balance-mode")).setSelection(BalanceSettings.Mode.SPEED.ordinal());
                ((android.widget.EditText)root.findViewWithTag("settings-balance-attempts")).setText("2");
                root.findViewWithTag("settings-save").performClick();
                assertFalse(dialog.get().isShowing());
            });
            assertEquals(BalanceSettings.Mode.SPEED,repo.balance().mode);
            assertEquals(2,repo.balance().attempts);
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before auto");
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@10.0.2.2:1?encryption=none&security=none&type=tcp#QA-STALE\n"
                        +"vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@10.0.2.2:1083?encryption=none&security=none&type=tcp#QA-BALANCE");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==2,15000,"balance import");
                repo.saveAll(new ConnectionSettings(1500,6,false),RoutingSettings.defaults(),DnsSettings.defaults(),
                    RecoverySettings.defaults(),new BalanceSettings(BalanceSettings.Mode.SPEED,2));
                ins.runOnMainSync(()->{
                    app.scanResults.clear();
                    // Model stale batch results; actual connection must reverify both.
                    app.scanResults.put(0,new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,10,100,"QA"));
                    app.scanResults.put(1,new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,20,10,"QA"));
                    app.select(0);app.update(IglaApp.State.STARTING,"QA auto");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.AUTO_CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE&&app.active==1&&app.selected==1,90000,"auto "+engine+" connected");
                ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
                Network n=cm.getActiveNetwork();
                NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
                assertNotNull(caps);assertTrue(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
                await(ins,()->!app.speedChecking&&app.connectedSpeeds.get(1)!=null,25000,"auto "+engine+" speed");
                Log.i("SingleApkQA","BALANCE_TUN PASS engine="+engine);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,15000,"auto disconnect");
                SystemClock.sleep(1000);assertOrdinary(cm);
            }
        }finally{
            repo.saveAll(oldConnection,oldRouting,oldDns,oldRecovery,old);
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }

    @Test public void twoHopChainThroughActualTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        ChainSettings old=repo.chain();BalanceSettings oldBalance=repo.balance();RecoverySettings oldRecovery=repo.recovery();
        ConnectionSettings oldConnection=repo.connection();RoutingSettings oldRouting=repo.routing();DnsSettings oldDns=repo.dns();
        try {
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before chain");
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:1088#QA-ENTRY\nsocks://10.0.2.2:1084#QA-DEAD-ENTRY\n"
                        +"vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@10.0.2.2:1083?encryption=none&security=none&type=tcp#QA-EXIT");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==3,15000,"chain import");
                for(int entry:new int[]{1,0}){
                    ChainSettings settings=new ChainSettings(true,ProfileList.identity(app.profiles.get(entry)));
                    repo.saveAll(new ConnectionSettings(1500,6,false),RoutingSettings.defaults(),DnsSettings.defaults(),
                        RecoverySettings.defaults(),BalanceSettings.defaults(),settings);
                    assertEquals(settings.entryId,repo.chain().entryId);
                    ins.runOnMainSync(()->{
                        app.select(2);app.update(IglaApp.State.STARTING,"QA chain");
                        activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                    });
                    ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
                    if(entry==1){
                        await(ins,()->app.state==IglaApp.State.IDLE,45000,"chain dead entry rejected");
                        assertOrdinary(cm);
                        Log.i("SingleApkQA","CHAIN_NO_DIRECT_FALLBACK PASS engine="+engine);
                    }else{
                        await(ins,()->app.state==IglaApp.State.ACTIVE&&app.active==2,90000,"chain "+engine+" connected");
                        Network n=cm.getActiveNetwork();
                        NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
                        assertNotNull(caps);assertTrue(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
                        await(ins,()->!app.speedChecking&&app.connectedSpeeds.get(2)!=null,25000,"chain "+engine+" speed");
                        Log.i("SingleApkQA","CHAIN_TUN PASS engine="+engine);
                        ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                        await(ins,()->app.state==IglaApp.State.IDLE,15000,"chain disconnect");
                    }
                    SystemClock.sleep(1000);
                }
            }
        }finally{
            repo.saveAll(oldConnection,oldRouting,oldDns,oldRecovery,oldBalance,old);
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }

    @Test public void prepareAlwaysOnVerifiedProfile() throws Exception{
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        String engine=InstrumentationRegistry.getArguments().getString("engine","Xray");
        assertTrue(engine.equals(EngineManager.XRAY)||engine.equals(EngineManager.SING));
        await(ins,()->app.state==IglaApp.State.IDLE,15000,"always-on preparation idle");
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        int port=engine.equals(EngineManager.XRAY)?1089:1090;
        try{
            ins.runOnMainSync(()->{app.engines.mode(engine);if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                app.importServers("socks://10.0.2.2:"+port+"#always-on\nsocks://10.0.2.2:1#do-not-select");});
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==2,15000,"always-on import");
            repo.saveAll(new ConnectionSettings(1500,6,false),RoutingSettings.defaults(),DnsSettings.defaults(),RecoverySettings.defaults(),BalanceSettings.defaults(),ChainSettings.defaults());
            ins.runOnMainSync(()->{app.select(0);app.update(IglaApp.State.STARTING,"QA always-on profile");activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));});
            await(ins,()->app.state==IglaApp.State.ACTIVE&&app.active==0,60000,"always-on verified baseline");
            assertEquals(0,app.alwaysOnProfileIndex());
            ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
            await(ins,()->app.state==IglaApp.State.IDLE,60000,"always-on setup stop");
            ins.runOnMainSync(()->app.select(1));
            assertEquals(0,app.alwaysOnProfileIndex());
            Log.i("SingleApkQA","ALWAYS_ON_PREPARED engine="+engine);
        }finally{ins.runOnMainSync(()->{if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));activity.finish();});}
    }

    @Test public void activeRecoveryAfterRemoteFailureBothCores() throws Exception{
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RecoverySettings old=repo.recovery();ConnectionSettings oldConn=repo.connection();
        RoutingSettings oldRoute=repo.routing();DnsSettings oldDns=repo.dns();
        try{
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle active recovery");
                String tag=EngineManager.XRAY.equals(engine)?"xray":"sing";
                int port=EngineManager.XRAY.equals(engine)?1089:1090;
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("socks://10.0.2.2:"+port+"#primary\nsocks://10.0.2.2:1081#backup");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==2,15000,"active recovery import");
                repo.saveAll(new ConnectionSettings(1500,6,false),
                    new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,java.util.Collections.emptyList(),java.util.Collections.emptyList(),RoutingSettings.parseRules("block domain blocked.example"),false,java.util.Collections.emptyList()),
                    DnsSettings.defaults(),new RecoverySettings(true,ProfileList.identity(app.profiles.get(1)),1,15,true));
                ins.runOnMainSync(()->{app.select(0);app.update(IglaApp.State.STARTING,"QA recovery");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));});
                await(ins,()->app.state==IglaApp.State.ACTIVE&&app.active==0,60000,"active primary "+engine);
                await(ins,()->!app.speedChecking,30000,"primary speed finished");
                Network vpn=new TunTraffic(app,()->false).awaitVpn();
                assertGeoResponse(app,vpn,"198.51.100.42",80,"fixture","/geo-recovery-trip-"+tag,"GEO_PROXY_OK");
                await(ins,()->app.state==IglaApp.State.ACTIVE&&app.active==1&&app.selected==1,210000,"active backup "+engine);
                Network backup=new TunTraffic(app,()->false).awaitVpn();
                assertGeoResponse(app,backup,"198.51.100.42",80,"fixture","/geo-recovery-restored-"+tag,"GEO_PROXY_OK");
                Log.i("SingleApkQA","ACTIVE_RECOVERY_PASS engine="+engine);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,60000,"recovery manual stop");
                SystemClock.sleep(2000);assertEquals(IglaApp.State.IDLE,app.state);
                Log.i("SingleApkQA","RECOVERY_MANUAL_STOP_PASS engine="+engine);
            }
        }finally{
            ins.runOnMainSync(()->{if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));activity.finish();});
            repo.saveAll(oldConn,oldRoute,oldDns,old);
        }
    }
    @Test public void backupAfterFailedPrimaryThroughActualTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        RecoverySettings old=repo.recovery();
        ConnectionSettings oldConnection=repo.connection();RoutingSettings oldRouting=repo.routing();DnsSettings oldDns=repo.dns();
        try {
            for(String engine:new String[]{EngineManager.XRAY,EngineManager.SING}){
                await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before backup");
                ins.runOnMainSync(()->{
                    app.engines.mode(engine);
                    if(!app.profiles.isEmpty())app.queueListEdit(null,true);
                    app.importServers("vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@10.0.2.2:1?encryption=none&security=none&type=tcp#QA-DEAD\n"
                        +"vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@10.0.2.2:1083?encryption=none&security=none&type=tcp#QA-BACKUP");
                });
                await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==2,15000,"backup import");
                String backupId=ProfileList.identity(app.profiles.get(1));
                RecoverySettings settings=new RecoverySettings(true,backupId,1);
                assertEquals(java.util.Arrays.asList(0,1),settings.attempts(app.profiles,0));
                assertEquals(java.util.Arrays.asList(1),settings.attempts(app.profiles,1));
                assertEquals(java.util.Collections.singletonList(0),settings.attempts(java.util.Collections.singletonList(app.profiles.get(0)),0));
                repo.saveAll(new ConnectionSettings(1500,6,false),RoutingSettings.defaults(),DnsSettings.defaults(),settings);
                assertEquals(backupId,repo.recovery().backupId);
                ins.runOnMainSync(()->{
                    app.select(0);app.update(IglaApp.State.STARTING,"QA backup");
                    activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
                });
                await(ins,()->app.state==IglaApp.State.ACTIVE&&app.active==1&&app.selected==1,90000,"backup "+engine+" connected");
                ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
                Network n=cm.getActiveNetwork();
                NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
                assertNotNull(caps);assertTrue(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
                await(ins,()->!app.speedChecking&&app.connectedSpeeds.get(1)!=null,25000,"backup "+engine+" speed");
                Log.i("SingleApkQA","BACKUP_TUN PASS engine="+engine);
                ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
                await(ins,()->app.state==IglaApp.State.IDLE,15000,"backup disconnect");
                SystemClock.sleep(1000);
                assertOrdinary(cm);
            }
        }finally{
            repo.saveAll(oldConnection,oldRouting,oldDns,old);
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }

    @Test public void newProtocolThroughRealTun() throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        assertTrue(BuildConfig.QA_PROXY_FIXTURE&&BuildConfig.SINGLE_APK_TUN);
        String scenario=InstrumentationRegistry.getArguments().getString("scenario","");
        final String engine,profile;
        switch(scenario){
            case "trojan-xray":
            case "trojan-sing":
                engine=scenario.endsWith("xray")?EngineManager.XRAY:EngineManager.SING;
                profile="trojan://igla-qa-password@10.0.2.2:1191?security=tls&sni=qa-protocol.example#QA-Trojan";break;
            case "hy2-sing":
                engine=EngineManager.SING;
                profile="hy2://igla-qa-password@10.0.2.2:1192?sni=qa-protocol.example&obfs=salamander&obfs-password=igla-qa-obfs&upMbps=20&downMbps=80#QA-HY2";break;
            case "tuic-sing":
                engine=EngineManager.SING;
                profile="tuic://c05badbe-df6d-4bd9-841d-71bbf05db5ad:igla-qa-password@10.0.2.2:1193?sni=qa-protocol.example&congestionControl=bbr&udpRelayMode=native#QA-TUIC";break;
            case "reality-xray":
            case "reality-sing":
                engine=scenario.endsWith("xray")?EngineManager.XRAY:EngineManager.SING;
                String pub=InstrumentationRegistry.getArguments().getString("realityPublic","");
                assertTrue("invalid fixture public key",pub.matches("[A-Za-z0-9_-]{43}"));
                profile="vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@10.0.2.2:1194?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&serverName=qa-protocol.example&publicKey="+pub+"&shortId=deadbeef&fp=chrome#QA-REALITY";break;
            case "xhttp-packet-xray":
            case "xhttp-stream-xray":
                engine=EngineManager.XRAY;
                profile="vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@10.0.2.2:1195?security=tls&network=splithttp&encryption=none&sni=qa-protocol.example&host=qa-protocol.example&path=%2Fqa-xhttp&mode="+(scenario.contains("packet")?"packet-up":"stream-up")+"&xPaddingBytes=100-500#QA-XHTTP";break;
            case "fragment-xray":
            case "fragment-sing":
            case "fragment-utls-sing":
                engine=scenario.equals("fragment-xray")?EngineManager.XRAY:EngineManager.SING;
                profile="trojan://igla-qa-password@10.0.2.2:1197?security=tls&sni=qa-protocol.example"+(scenario.equals("fragment-utls-sing")?"&fp=chrome":"")+"#QA-Fragment";break;
            case "noise-xray":
                engine=EngineManager.XRAY;
                profile="hy2://igla-qa-password@10.0.2.2:1198?sni=qa-protocol.example#QA-UDP-Noise";break;
            default: throw new AssertionError("Unknown QA scenario");
        }
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        SettingsRepository repo=new SettingsRepository(app);
        ConnectionSettings oldConnection=repo.connection();
        try{
            await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle protocol");
            if(scenario.startsWith("fragment-")||scenario.equals("noise-xray")){
                repo.saveConnection(new ConnectionSettings(1500,18,false,false,60,15,false,false,scenario.startsWith("fragment-"),scenario.equals("noise-xray"),ConnectionSettings.IpMode.DUAL,true));
            }
            ins.runOnMainSync(()->{app.engines.mode(engine);if(!app.profiles.isEmpty())app.queueListEdit(null,true);app.importServers(profile);});
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"protocol imported");
            ins.runOnMainSync(()->{
                app.select(0);app.update(IglaApp.State.STARTING,"QA protocol");
                activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
            });
            await(ins,()->app.state==IglaApp.State.ACTIVE,90000,"protocol "+scenario+" connected");
            assertEquals(engine,app.activeEngine);
            Network vpn=new TunTraffic(app,()->false).awaitVpn();
            assertGeoResponse(app,vpn,"198.51.100.42",80,"fixture","/geo-protocol-"+scenario+"-v4","GEO_PROXY_OK");
            assertGeoResponse(app,vpn,"2001:db8::42",80,"fixture","/geo-protocol-"+scenario+"-v6","GEO_PROXY_OK");
            Log.i("SingleApkQA","PROTOCOL_TUN PASS scenario="+scenario);
            ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
            await(ins,()->app.state==IglaApp.State.IDLE,30000,"protocol disconnect");
            // The app's stop callback and Android's default-network publication
            // are asynchronous. Require a real ordinary network and removal
            // of the previous VPN network, within a bounded observation window.
            ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
            await(ins,()->{
                Network ordinary=cm.getActiveNetwork();
                NetworkCapabilities caps=ordinary==null?null:cm.getNetworkCapabilities(ordinary);
                return caps!=null&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    &&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    &&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    &&cm.getNetworkCapabilities(vpn)==null;
            },15000,"protocol ordinary network restored");
            assertOrdinary(cm);
            Log.i("SingleApkQA","PROTOCOL_DISCONNECT PASS scenario="+scenario);
        }finally{
            repo.saveConnection(oldConnection);
            ins.runOnMainSync(()->{if(app.state!=IglaApp.State.IDLE)activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));activity.finish();});
        }
    }

    @Test public void vlessXrayTcpThroughActualTun() throws Exception { vless(EngineManager.XRAY); }
    @Test public void vlessSingBoxTcpThroughActualTun() throws Exception { vless(EngineManager.SING); }

    private void vless(String engine) throws Exception {
        android.app.Instrumentation ins=InstrumentationRegistry.getInstrumentation();
        IglaApp app=(IglaApp)ins.getTargetContext().getApplicationContext();
        assertTrue(BuildConfig.SINGLE_APK_TUN && BuildConfig.QA_PROXY_FIXTURE);
        Activity activity=ins.startActivitySync(new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try {
            await(ins,()->app.state==IglaApp.State.IDLE,15000,"idle before VLESS");
            ins.runOnMainSync(()->{
                app.engines.mode(engine);
                if(!app.profiles.isEmpty()) app.queueListEdit(null,true);
                app.importServers("vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@10.0.2.2:1083?encryption=none&security=none&type=tcp#QA-VLESS");
            });
            await(ins,()->app.state==IglaApp.State.IDLE&&app.profiles.size()==1,15000,"VLESS import");
            ins.runOnMainSync(()->{
                app.select(0); app.update(IglaApp.State.STARTING,"QA VLESS");
                activity.startForegroundService(new Intent(activity,TunnelService.class).setAction(TunnelService.CONNECT));
            });
            await(ins,()->app.state==IglaApp.State.ACTIVE&&app.active==0,65000,"VLESS "+engine+" connected");
            ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
            Network n=cm.getActiveNetwork();
            NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
            assertNotNull(caps); assertTrue(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
            await(ins,()->!app.speedChecking&&app.connectedSpeeds.get(0)!=null,25000,"VLESS "+engine+" speed");
            Log.i("SingleApkQA","VLESS_TUN PASS engine="+engine);
            ins.runOnMainSync(()->activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT)));
            await(ins,()->app.state==IglaApp.State.IDLE,15000,"VLESS disconnect");
        } finally {
            ins.runOnMainSync(()->{
                if(app.state!=IglaApp.State.IDLE)
                    activity.startService(new Intent(activity,TunnelService.class).setAction(TunnelService.DISCONNECT));
                activity.finish();
            });
        }
    }

    private static void await(android.app.Instrumentation ins,java.util.function.BooleanSupplier ready,long max,String label) {
        long end=SystemClock.elapsedRealtime()+max;
        while(SystemClock.elapsedRealtime()<end) {
            AtomicBoolean ok=new AtomicBoolean();
            ins.runOnMainSync(()->ok.set(ready.getAsBoolean()));
            if(ok.get()) {Log.i("SingleApkQA",label+" PASS");return;}
            SystemClock.sleep(100);
        }
        fail(label+" deadline");
    }
}
