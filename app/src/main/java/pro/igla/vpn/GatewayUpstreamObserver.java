package pro.igla.vpn;

import android.net.Network;
import java.lang.reflect.Proxy;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Read-only tethering upstream lifecycle for an owned Gateway TUN.
 * No preference mutation, no tethering start, no claim of a kill switch. */
final class GatewayUpstreamObserver implements AutoCloseable {
 private final Object manager,callback;
 private final Class<?> type;
 private final Network expected;
 private final CountDownLatch initial=new CountDownLatch(1);
 private final AtomicBoolean unexpected=new AtomicBoolean(),selected=new AtomicBoolean();
 private volatile boolean registered,closed;
 private GatewayUpstreamObserver(Object manager,Network expected)throws Exception{
  this.manager=manager;this.expected=expected;
  type=Class.forName("android.net.TetheringManager$TetheringEventCallback");
  callback=Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(p,m,a)->{
   switch(m.getName()){
    case "hashCode":return System.identityHashCode(p);
    case "equals":return p==a[0];
    case "toString":return "igla-gateway-upstream-observer";
    case "onUpstreamChanged":
     Network actual=(Network)a[0];
     if(actual!=null){if(expected.equals(actual))selected.set(true);unexpected.set(true);}
     android.util.Log.i("IglaGatewayProbe","GATEWAY_UPSTREAM_EVENT expected="+expected+" actual="+actual+" selected="+expected.equals(actual));
     initial.countDown();return null;
    default:return null;
   }
  });
 }
 static GatewayUpstreamObserver open(Object manager,Network expected)throws Exception{
  if(manager==null||expected==null||android.os.Process.myUid()!=2000)throw new SecurityException("Owned shell Gateway required");
  GatewayUpstreamObserver o=new GatewayUpstreamObserver(manager,expected);
  try{
   o.registered=true;
   manager.getClass().getMethod("registerTetheringEventCallback",Executor.class,o.type).invoke(manager,(Executor)Runnable::run,o.callback);
   if(!o.initial.await(5,TimeUnit.SECONDS))throw new IllegalStateException("No initial upstream callback");
   o.requireIdle();return o;
  }catch(Exception e){try{o.close();}catch(Exception cleanup){e.addSuppressed(cleanup);}throw e;}
 }
 void requireIdle()throws Exception{
  if(closed||initial.getCount()!=0||unexpected.get())throw new IllegalStateException("Upstream not idle");
  String[] active=(String[])manager.getClass().getMethod("getTetheredIfaces").invoke(manager);
  if(active==null||active.length!=0)throw new IllegalStateException("Tethering active");
 }
 boolean observed(){return initial.getCount()==0;}
 boolean idle(){return observed()&&!unexpected.get();}
 boolean selected(){return selected.get();}
 boolean closed(){return closed;}
 @Override public void close()throws Exception{
  if(registered&&!closed){manager.getClass().getMethod("unregisterTetheringEventCallback",type).invoke(manager,callback);closed=true;}
 }
}
