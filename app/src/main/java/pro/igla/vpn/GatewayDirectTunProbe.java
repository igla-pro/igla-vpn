package pro.igla.vpn;

import android.net.LinkAddress;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.content.pm.PackageManager;
import java.net.NetworkInterface;
import java.lang.reflect.InvocationTargetException;
import java.util.Collection;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuBinderWrapper;
import rikka.shizuku.SystemServiceHelper;

/** Fixed, user-initiated test only. No UserService, raw transaction guesses, hidden-API exemptions,
 * shell command, registered network, addresses, upstream or routing changes. */
final class GatewayDirectTunProbe implements AutoCloseable {
 private static final String DESCRIPTOR="android.net.ITestNetworkManager";
 private static final AtomicBoolean BUSY=new AtomicBoolean();
 private final Handler main=new Handler(Looper.getMainLooper());
 private final Consumer<String> progress,done;
 private final AtomicBoolean cancelled=new AtomicBoolean();
 private volatile String stage="PRECHECK";
 private String discovery="none";
 private boolean closed;
 private long started;
 private final Runnable timeout;
 GatewayDirectTunProbe(Consumer<String> progress,Consumer<String> done){
  this.progress=progress;this.done=done;
  timeout=()->{
   cancelled.set(true);
   if(!closed)this.progress.accept("FAIL_TIMEOUT_DIRECT | stage="+stage+" | вызов ещё выполняется; повторный тест заблокирован до завершения");
  };
 }
 static boolean busy(){return BUSY.get();}
 void start(){
  if(closed)return;
  if(!BUSY.compareAndSet(false,true)){done.accept("FAIL_BUSY | предыдущий вызов ещё не завершён");return;}
  started=SystemClock.elapsedRealtime();main.postDelayed(timeout,20000);
  new Thread(()->{
   String result;
   try{result=runProbe();}
   catch(Exception|LinkageError e){result="FAIL_DIRECT | stage="+stage+" | error="+e.getClass().getSimpleName();}
   finally{BUSY.set(false);}
   final String report=result;
   main.post(()->{
    main.removeCallbacks(timeout);
    if(!closed)done.accept(report+" | elapsed="+(SystemClock.elapsedRealtime()-started)+" ms");
   });
  },"igla-direct-tun-probe").start();
 }
 private void step(String name){
  stage=name;
  main.post(()->{if(!closed&&!cancelled.get())progress.accept("выполняется | DIRECT_"+name);});
 }
 private void checkCancelled()throws java.io.InterruptedIOException{
  if(cancelled.get())throw new java.io.InterruptedIOException("Cancelled");
 }
 private String runProbe(){
  ParcelFileDescriptor fd=null;String name=null,error="";
  boolean descriptor=false,present=false,closedFd=false,removed=false;
  try{
   step("PRECHECK");
   if(!Shizuku.pingBinder()||Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED||
       Shizuku.getUid()!=2000||Shizuku.checkRemotePermission("android.permission.MANAGE_TEST_NETWORKS")!=PackageManager.PERMISSION_GRANTED)
    throw new SecurityException("Shell permission missing");
   checkCancelled();step("SERVICE_LOOKUP");
   IBinder raw=SystemServiceHelper.getSystemService("test_network");
   discovery=GatewayTunPolicy.discovery(raw!=null);
   if(raw==null){
    checkCancelled();step("CONNECTIVITY_LOOKUP");
    IBinder connectivity=SystemServiceHelper.getSystemService("connectivity");
    if(connectivity==null)throw new IllegalStateException("Connectivity service not visible");
    checkCancelled();step("CONNECTIVITY_PROXY");
    String connectivityDescriptor="android.net.IConnectivityManager";
    Class<?> connectivityInterface=Class.forName(connectivityDescriptor);
    Object connectivityProxy=wrapped(connectivity,connectivityDescriptor);
    checkCancelled();step("START_OR_GET_TEST_SERVICE");
    Object response=connectivityInterface.getMethod("startOrGetTestNetworkService").invoke(connectivityProxy);
    if(!(response instanceof IBinder))throw new IllegalStateException("No test network binder returned");
    raw=(IBinder)response;
   }
   checkCancelled();step("WRAPPED_INTERFACE");
   Class<?> iface=Class.forName(DESCRIPTOR);
   Object proxy=wrapped(raw,DESCRIPTOR);
   step("MANAGER_CONSTRUCTOR");
   Class<?> managerType=Class.forName("android.net.TestNetworkManager");
   Object manager=managerType.getConstructor(iface).newInstance(proxy);
   checkCancelled();step("CREATE_TUN");
   Object tun;
   try{tun=managerType.getMethod("createTunInterface",Collection.class).invoke(manager,Collections.emptyList());}
   catch(NoSuchMethodException old){tun=managerType.getMethod("createTunInterface",LinkAddress[].class).invoke(manager,(Object)new LinkAddress[0]);}
   step("GET_FD");
   fd=(ParcelFileDescriptor)tun.getClass().getMethod("getFileDescriptor").invoke(tun);
   name=(String)tun.getClass().getMethod("getInterfaceName").invoke(tun);
   descriptor=fd!=null&&fd.getFileDescriptor().valid();
   step("OBSERVE");
   if(name!=null&&name.matches("testtun[0-9]+"))present=await(name,true);
  }catch(Exception|LinkageError e){
   Throwable cause=e instanceof InvocationTargetException&&e.getCause()!=null?e.getCause():e;
   error=stage+":"+cause.getClass().getSimpleName();
  }finally{
   if(fd!=null)try{fd.close();closedFd=true;}catch(java.io.IOException e){error="CLOSE:IOException";}
   if(present&&closedFd)try{removed=await(name,false);}catch(Exception e){error="VERIFY_CLEANUP:"+e.getClass().getSimpleName();}
  }
  return GatewayTunPolicy.directVerdict(cancelled.get(),descriptor,present,closedFd,removed)
   +" | backend=ShizukuBinderWrapper | discovery="+discovery+" | interface="+(name==null?"—":name)+" | fd="+descriptor+
   " | present="+present+" | closed="+closedFd+" | removed="+removed+(error.isEmpty()?"":" | error="+error);
 }
 private static Object wrapped(IBinder raw,String descriptor)throws Exception{
  if(!descriptor.equals(raw.getInterfaceDescriptor()))throw new SecurityException("Unexpected descriptor");
  Object proxy=Class.forName(descriptor+"$Stub").getMethod("asInterface",IBinder.class).invoke(null,new ShizukuBinderWrapper(raw));
  if(proxy==null)throw new IllegalStateException("No proxy");
  return proxy;
 }
 private static boolean await(String name,boolean exists)throws java.net.SocketException{
  long end=SystemClock.elapsedRealtime()+1500;
  do{
   if((NetworkInterface.getByName(name)!=null)==exists)return true;
   SystemClock.sleep(50);
  }while(SystemClock.elapsedRealtime()<end);
  return false;
 }
 @Override public void close(){closed=true;cancelled.set(true);main.removeCallbacks(timeout);}
}
