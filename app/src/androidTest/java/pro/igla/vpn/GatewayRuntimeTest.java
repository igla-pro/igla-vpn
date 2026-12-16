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
  assertTrue(android.os.Process.myUid()>=10000);
  assertEquals(1049,app.getPackageManager().getPackageInfo("moe.shizuku.privileged.api",0).versionCode);
  Intent i=new Intent(app,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
  android.app.Activity activity=inst.startActivitySync(i);
  try{
   long end=SystemClock.elapsedRealtime()+20000;
   while(!Shizuku.pingBinder()&&SystemClock.elapsedRealtime()<end)SystemClock.sleep(200);
   assertTrue("Shizuku Binder missing",Shizuku.pingBinder());
   if(Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED){
    inst.runOnMainSync(()->Shizuku.requestPermission(9071));
    end=SystemClock.elapsedRealtime()+20000;
    while(Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED&&SystemClock.elapsedRealtime()<end){
     AccessibilityNodeInfo root=inst.getUiAutomation().getRootInActiveWindow();
     if(root!=null&&"moe.shizuku.privileged.api".contentEquals(root.getPackageName())){
      for(AccessibilityNodeInfo n:root.findAccessibilityNodeInfosByText("Allow all the time")){
       if("Allow all the time".contentEquals(n.getText())&&n.isClickable()){n.performAction(AccessibilityNodeInfo.ACTION_CLICK);break;}
      }
     }
     SystemClock.sleep(250);
    }
   }
   assertEquals("Explicit Shizuku grant",PackageManager.PERMISSION_GRANTED,Shizuku.checkSelfPermission());
   assertEquals(2000,Shizuku.getUid());
   for(String permission:new String[]{"MANAGE_TEST_NETWORKS","TETHER_PRIVILEGED","NETWORK_SETTINGS"})
    assertEquals(permission,PackageManager.PERMISSION_GRANTED,Shizuku.checkRemotePermission("android.permission."+permission));
   String tun=probe(false);android.util.Log.i("IglaGatewayQA","TUN "+tun);
   assertTrue(tun,tun.startsWith("PASS | UID=2000 | ")&&GatewayTunPolicy.fieldTrue(tun,"fd")&&GatewayTunPolicy.fieldTrue(tun,"present")&&GatewayTunPolicy.fieldTrue(tun,"closed")&&GatewayTunPolicy.fieldTrue(tun,"removed"));
   String net=probe(true);android.util.Log.i("IglaGatewayQA","NETWORK "+net);
   assertTrue(net,net.startsWith("PASS | observer=app | ")&&GatewayTunPolicy.fieldTrue(net,"registered")&&GatewayTunPolicy.fieldTrue(net,"capabilitiesObserved")&&GatewayTunPolicy.fieldTrue(net,"isolated")&&GatewayTunPolicy.fieldTrue(net,"defaultUnchanged")&&GatewayTunPolicy.fieldTrue(net,"teardown")&&GatewayTunPolicy.fieldTrue(net,"networkGone")&&GatewayTunPolicy.fieldTrue(net,"appNetworkGone")&&GatewayTunPolicy.fieldTrue(net,"removed"));
   android.util.Log.i("IglaGatewayQA","GATEWAY_RUNTIME_PASS");
  }finally{inst.runOnMainSync(activity::finish);}
 }
 private String probe(boolean network)throws Exception{
  CountDownLatch latch=new CountDownLatch(1);AtomicReference<String> report=new AtomicReference<>();
  AtomicReference<GatewayTunProbeClient> client=new AtomicReference<>();
  inst.runOnMainSync(()->{
   GatewayTunProbeClient c=new GatewayTunProbeClient(app,network,p->android.util.Log.i("IglaGatewayQA",p),r->{report.set(r);latch.countDown();});
   client.set(c);c.start();
  });
  try{assertTrue("Runtime callback timeout",latch.await(85,TimeUnit.SECONDS));return report.get();}
  finally{inst.runOnMainSync(()->{if(client.get()!=null)client.get().close();});}
 }
}
