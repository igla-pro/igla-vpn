package pro.igla.vpn;

import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.SystemClock;
import android.view.accessibility.AccessibilityNodeInfo;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import rikka.shizuku.Shizuku;
import static org.junit.Assert.*;

/** Real Shizuku, real shell service, ordinary app observer; no adopted shell identity. */
public class GatewayRuntimeTest {
 private final Instrumentation inst=InstrumentationRegistry.getInstrumentation();
 private final Context app=inst.getTargetContext();
 @Test public void realGatewayLifecycle() throws Exception{
  assertEquals(35,Build.VERSION.SDK_INT);
  assertEquals("0.9.9.14.17",BuildConfig.VERSION_NAME);
  assertEquals(81,BuildConfig.VERSION_CODE);
  assertTrue(android.os.Process.myUid()>=10000);
  assertEquals(1049,app.getPackageManager().getPackageInfo("moe.shizuku.privileged.api",0).versionCode);
  Intent i=new Intent(app,GatewayLabActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
  android.app.Activity activity=inst.startActivitySync(i);
  try{
   long end=SystemClock.elapsedRealtime()+20000;
   while(!Shizuku.pingBinder()&&SystemClock.elapsedRealtime()<end)SystemClock.sleep(200);
   assertTrue("Shizuku Binder missing",Shizuku.pingBinder());
   if(Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED){
    android.app.UiAutomation ui=inst.getUiAutomation();
    android.accessibilityservice.AccessibilityServiceInfo info=ui.getServiceInfo();
    info.flags|=android.accessibilityservice.AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS|android.accessibilityservice.AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
    ui.setServiceInfo(info);
    AtomicReference<Integer> permissionResult=new AtomicReference<>();
    Shizuku.OnRequestPermissionResultListener listener=(code,grant)->{if(code==9041)permissionResult.set(grant);};
    Shizuku.addRequestPermissionResultListener(listener);
    try{
     inst.runOnMainSync(()->{
      android.view.View button=activity.getWindow().getDecorView().findViewWithTag("gateway-authorize");
      assertNotNull("Gateway authorization button",button);
      assertTrue("Authorization button enabled",button.isEnabled());
      assertTrue("Request through actual Gateway Lab",button.performClick());
     });
     end=SystemClock.elapsedRealtime()+35000;
     boolean clicked=false;long nextLog=0;
     while(Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED&&SystemClock.elapsedRealtime()<end){
      if(permissionResult.get()!=null&&permissionResult.get()!=PackageManager.PERMISSION_GRANTED)break;
      java.util.List<AccessibilityNodeInfo> roots=new java.util.ArrayList<>();
      AccessibilityNodeInfo active=ui.getRootInActiveWindow();if(active!=null)roots.add(active);
      for(android.view.accessibility.AccessibilityWindowInfo window:ui.getWindows()){
       AccessibilityNodeInfo root=window.getRoot();if(root!=null)roots.add(root);
      }
      for(AccessibilityNodeInfo root:roots){
       if(!"moe.shizuku.privileged.api".contentEquals(root.getPackageName()))continue;
       if(!clicked){
        for(AccessibilityNodeInfo n:root.findAccessibilityNodeInfosByViewId("android:id/button1")){
         if("Allow all the time".contentEquals(n.getText())&&n.isVisibleToUser()){
          clicked=n.performAction(AccessibilityNodeInfo.ACTION_CLICK);
          android.util.Log.i("IglaGatewayQA","Official authorization button click="+clicked);
          if(clicked)break;
         }
        }
        if(!clicked)for(AccessibilityNodeInfo n:root.findAccessibilityNodeInfosByText("Allow all the time")){
         if("Allow all the time".contentEquals(n.getText())&&n.isVisibleToUser()){
          clicked=n.performAction(AccessibilityNodeInfo.ACTION_CLICK);
          if(clicked)break;
         }
        }
       }
      }
      if(SystemClock.elapsedRealtime()>=nextLog){
       nextLog=SystemClock.elapsedRealtime()+3000;
       android.util.Log.i("IglaGatewayQA","Authorization active="+(active==null?"null":active.getPackageName())+" clicked="+clicked+" callback="+permissionResult.get()+" rationale="+Shizuku.shouldShowRequestPermissionRationale());
       for(AccessibilityNodeInfo root:roots)logWindow(root,0,new int[]{0});
      }
      SystemClock.sleep(250);
     }
    }finally{Shizuku.removeRequestPermissionResultListener(listener);}
   }
   assertEquals("Explicit Shizuku grant",PackageManager.PERMISSION_GRANTED,Shizuku.checkSelfPermission());
   assertEquals(2000,Shizuku.getUid());
   for(String permission:new String[]{"MANAGE_TEST_NETWORKS","TETHER_PRIVILEGED","NETWORK_SETTINGS"})
    assertEquals(permission,PackageManager.PERMISSION_GRANTED,Shizuku.checkRemotePermission("android.permission."+permission));
   String tun=probe(false);android.util.Log.i("IglaGatewayQA","TUN "+tun);
   assertTrue(tun,tun.startsWith("PASS | UID=2000 | ")&&GatewayTunPolicy.fieldTrue(tun,"fd")&&GatewayTunPolicy.fieldTrue(tun,"present")&&GatewayTunPolicy.fieldTrue(tun,"closed")&&GatewayTunPolicy.fieldTrue(tun,"removed"));
   String net=probe(true);android.util.Log.i("IglaGatewayQA","NETWORK "+net);
   assertTrue(net,net.startsWith("PASS | observer=app | ")&&GatewayTunPolicy.fieldTrue(net,"registered")&&GatewayTunPolicy.fieldTrue(net,"capabilitiesObserved")&&GatewayTunPolicy.fieldTrue(net,"isolated")&&GatewayTunPolicy.fieldTrue(net,"defaultUnchanged")&&GatewayTunPolicy.fieldTrue(net,"teardown")&&GatewayTunPolicy.fieldTrue(net,"networkGone")&&GatewayTunPolicy.fieldTrue(net,"appNetworkGone")&&GatewayTunPolicy.fieldTrue(net,"removed"));
   String capabilities=probe(false,true);
   android.util.Log.i("IglaGatewayQA","UPSTREAM_CAPS "+capabilities);
   assertTrue(capabilities,capabilities.startsWith("CAPABILITIES | "));
   assertTrue(capabilities,GatewayTunPolicy.fieldTrue(capabilities,"readOnly"));
   assertEquals("false",GatewayTunPolicy.field(capabilities,"gatewayEnabled"));
   String packet=probe(false,false,false,true);
   android.util.Log.i("IglaGatewayQA","PACKET "+packet);
   assertTrue(packet,packet.startsWith("PASS_ISOLATED_UDP | "));
   assertEquals("app",GatewayTunPolicy.field(packet,"observer"));
   assertEquals(Integer.toString(android.os.Process.myUid()),GatewayTunPolicy.field(packet,"observerUid"));
   for(String field:new String[]{"isolated","defaultUnchanged","cleanup","appNetworkGone"})assertTrue(packet,GatewayTunPolicy.fieldTrue(packet,field));
   for(String field:new String[]{"txPackets","rxPackets"})assertEquals(packet,"1",GatewayTunPolicy.field(packet,field));
   for(String field:new String[]{"upstreamSelected","vpnForwarding","externalClient"})assertEquals(packet,"false",GatewayTunPolicy.field(packet,field));
   if(BuildConfig.QA_GATEWAY_CORE){
    assertTrue(GatewayCoreQaPolicy.allowed());
    for(String engine:new String[]{"Xray","sing-box"}){
     String result=probe(false,false,false,true,engine);
     android.util.Log.i("IglaGatewayQA","CORE "+result);
     assertTrue(result,result.startsWith("PASS_CORE_ISOLATED_UDP | "));
     assertEquals(engine,GatewayTunPolicy.field(result,"engine"));
     for(String field:new String[]{"isolated","defaultUnchanged","cleanup","appNetworkGone","coreFixture","upstreamObserved","upstreamIdle","upstreamCallbackClosed"})assertTrue(result,GatewayTunPolicy.fieldTrue(result,field));
    }
   }
   if(BuildConfig.QA_GATEWAY_UPSTREAM){
    String experiment=probe(false,false,true);
    android.util.Log.i("IglaGatewayQA","UPSTREAM_EXPERIMENT "+experiment);
    boolean wifi="wifi".equals(GatewayTunPolicy.field(experiment,"path"));
    assertTrue(experiment,experiment.startsWith(wifi?"PASS_UPSTREAM_CLIENT_UDP | ":"PASS_UPSTREAM_UDP_FIXTURE | "));
    for(String field:new String[]{"selected","tetherStopped","preferenceReset","tunRemoved","networkGone","leaseHeld","leaseReleased","selectionStable"})assertTrue(experiment,GatewayTunPolicy.fieldTrue(experiment,field));
    for(String field:wifi?new String[]{"externalUdp","externalClient","apRestored"}:new String[]{"syntheticUdp","tapRemoved"})assertTrue(experiment,GatewayTunPolicy.fieldTrue(experiment,field));
   }
   android.util.Log.i("IglaGatewayQA","GATEWAY_RUNTIME_PASS");
  }finally{inst.runOnMainSync(activity::finish);}
 }
 private static void logWindow(AccessibilityNodeInfo node,int depth,int[] count){
  if(node==null||depth>7||count[0]++>70)return;
  android.util.Log.i("IglaGatewayQA","UI "+node.getPackageName()+" "+node.getViewIdResourceName()+" "+node.getText()+" clickable="+node.isClickable());
  for(int i=0;i<node.getChildCount();i++)logWindow(node.getChild(i),depth+1,count);
 }
 private String probe(boolean network)throws Exception{return probe(network,false);}
 private String probe(boolean network,boolean caps)throws Exception{return probe(network,caps,false);}
 private String probe(boolean network,boolean caps,boolean experiment)throws Exception{
  return probe(network,caps,experiment,false);
 }
 private String probe(boolean network,boolean caps,boolean experiment,boolean packet)throws Exception{
  return probe(network,caps,experiment,packet,null);
 }
 private String probe(boolean network,boolean caps,boolean experiment,boolean packet,String engine)throws Exception{
  GatewayTunProbeClient.CoreFixture fixture=null;
  if(engine!=null){java.lang.reflect.Method create=Class.forName("pro.igla.vpn.GatewayCoreFixture").getDeclaredMethod("create",String.class);create.setAccessible(true);fixture=(GatewayTunProbeClient.CoreFixture)create.invoke(null,engine);}
  final GatewayTunProbeClient.CoreFixture selected=fixture;
  CountDownLatch latch=new CountDownLatch(1);AtomicReference<String> report=new AtomicReference<>();
  AtomicReference<GatewayTunProbeClient> client=new AtomicReference<>();
  inst.runOnMainSync(()->{
   GatewayTunProbeClient c=new GatewayTunProbeClient(app,network,caps,experiment,packet,p->android.util.Log.i("IglaGatewayQA",p),r->{report.set(r);latch.countDown();});
   if(selected!=null)c.setCoreFixture(engine,selected);
   client.set(c);c.start();
  });
  try{assertTrue("Runtime callback timeout",latch.await((experiment||packet)?150:85,TimeUnit.SECONDS));return report.get();}
  finally{inst.runOnMainSync(()->{if(client.get()!=null)client.get().close();});}
 }
}
