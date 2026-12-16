package pro.igla.vpn;

import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.os.Binder;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import java.net.NetworkInterface;
import java.lang.reflect.InvocationTargetException;

/** One owned, addressless test network. Only shell creates and tears it down.
 * No arbitrary input, routing, upstream preference, or data forwarding. */
final class GatewayNetworkProbe {
 private Object manager;
 private ConnectivityManager cm;
 private ParcelFileDescriptor fd;
 private Network net;
 private String name;
 private Binder lifetime;
 private boolean attempted,finished;
 private String cleanupReport="";
 synchronized String open(Context context){
  if(finished||attempted||fd!=null)return "FAIL_SESSION";
  String stage="permission";
  try{
   if(android.os.Process.myUid()!=2000||
      context.checkSelfPermission("android.permission.MANAGE_TEST_NETWORKS")!=PackageManager.PERMISSION_GRANTED||
      context.checkSelfPermission("android.permission.NETWORK_SETTINGS")!=PackageManager.PERMISSION_GRANTED)
    throw new SecurityException("Missing network permissions");
   stage="manager";cm=context.getSystemService(ConnectivityManager.class);
   manager=context.getSystemService("test_network");
   if(cm==null||manager==null)throw new IllegalStateException("Network manager unavailable");
   stage="create_tun";Object tun;
   try{tun=manager.getClass().getMethod("createTunInterface",LinkAddress[].class).invoke(manager,(Object)new LinkAddress[0]);}
   catch(NoSuchMethodException e){tun=manager.getClass().getMethod("createTunInterface",java.util.Collection.class).invoke(manager,java.util.Collections.emptyList());}
   stage="descriptor";fd=(ParcelFileDescriptor)tun.getClass().getMethod("getFileDescriptor").invoke(tun);
   name=(String)tun.getClass().getMethod("getInterfaceName").invoke(tun);
   if(fd==null||!fd.getFileDescriptor().valid()||!GatewayTunPolicy.testInterface(name)||NetworkInterface.getByName(name)==null)
    throw new IllegalStateException("Unverified interface");
   stage="baseline";if(find()!=null)throw new IllegalStateException("Interface already registered");
   stage="setup";lifetime=new Binder();attempted=true;
   LinkProperties lp=new LinkProperties();lp.setInterfaceName(name);
   manager.getClass().getMethod("setupTestNetwork",LinkProperties.class,boolean.class,IBinder.class).invoke(manager,lp,true,lifetime);
   stage="observe_registration";net=awaitNetwork(3000);
   if(net==null)throw new IllegalStateException("Test network not listed");
   // Bounded lifetime even if client dies or abandons its request.
   Thread watchdog=new Thread(()->{SystemClock.sleep(12000);close();},"igla-test-network-watchdog");
   watchdog.setDaemon(true);watchdog.start();
   return "READY | UID=2000 | interface="+name+" | network="+net+" | fd=true | present=true | registered=true";
  }catch(Exception e){return "FAIL_OPEN | stage="+stage+" | error="+describe(e)+" | "+close();}
 }
 synchronized String close(){
  if(finished)return cleanupReport;
  finished=true;
  boolean teardown=false,gone=false,closed=false,removed=false;
  String error="";
  try{
   if(attempted&&manager!=null){
    if(net==null)net=awaitNetwork(1000);
    if(net!=null){
     manager.getClass().getMethod("teardownTestNetwork",Network.class).invoke(manager,net);teardown=true;
     long end=SystemClock.elapsedRealtime()+2500;
     do{boolean listed=false;for(Network n:cm.getAllNetworks())if(net.equals(n)){listed=true;break;}
      gone=!listed&&find()==null;if(gone)break;SystemClock.sleep(50);
     }while(SystemClock.elapsedRealtime()<end);
    }
   }
  }catch(Exception e){error="teardown:"+describe(e);}
  finally{
   if(fd!=null)try{fd.close();closed=true;}catch(Exception e){error+=";close:"+describe(e);}
   if(GatewayTunPolicy.testInterface(name)&&closed)try{
    long end=SystemClock.elapsedRealtime()+1500;
    do{removed=NetworkInterface.getByName(name)==null;if(removed)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);
   }catch(Exception e){error+=";interface:"+describe(e);}
   java.lang.ref.Reference.reachabilityFence(lifetime);
  }
  cleanupReport="CLEANUP | teardown="+teardown+" | networkGone="+gone+" | closed="+closed+" | removed="+removed+(error.isEmpty()?"":" | cleanupError="+error);
  return cleanupReport;
 }
 private Network find(){
  for(Network n:cm.getAllNetworks()){LinkProperties lp=cm.getLinkProperties(n);if(lp!=null&&name.equals(lp.getInterfaceName()))return n;}return null;
 }
 private Network awaitNetwork(long ms){
  long end=SystemClock.elapsedRealtime()+ms;
  do{Network n=find();if(n!=null)return n;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);return null;
 }
 static String describe(Exception e){
  Throwable x=e instanceof InvocationTargetException&&e.getCause()!=null?e.getCause():e;
  android.util.Log.e("IglaGatewayProbe","Network probe exception",x);
  String m=x.getMessage();if(m==null)return x.getClass().getSimpleName();
  m=m.replace('|','/').replace('\n',' ').replace('\r',' ');
  return x.getClass().getSimpleName()+":"+m.substring(0,Math.min(240,m.length()));
 }
}
