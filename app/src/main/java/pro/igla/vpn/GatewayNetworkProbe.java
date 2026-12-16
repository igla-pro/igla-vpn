package pro.igla.vpn;

import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Binder;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import java.net.NetworkInterface;
import java.lang.reflect.InvocationTargetException;
import java.util.Objects;

/** Short-lived, addressless test network, no client traffic or upstream selection.
 * Exact interface matching and explicit teardown; process death is the fallback
 * because the system test agent is tied to a binder in this UserService process. */
final class GatewayNetworkProbe {
 private GatewayNetworkProbe(){}
 static String run(Context context){
  ParcelFileDescriptor fd=null;String name=null,stage="permission",error="",cleanupError="";
  Object manager=null;ConnectivityManager cm=null;Network net=null,baseline=null;
  boolean valid=false,iface=false,registered=false,isolated=false,defaultSafe=false;
  boolean teardown=false,gone=false,closed=false,removed=false,setupAttempted=false;
  Binder lifetime=new Binder();
  try{
   if(context.checkSelfPermission("android.permission.MANAGE_TEST_NETWORKS")!=PackageManager.PERMISSION_GRANTED||
      context.checkSelfPermission("android.permission.NETWORK_SETTINGS")!=PackageManager.PERMISSION_GRANTED)
    throw new SecurityException("Missing network permissions");
   stage="connectivity";cm=context.getSystemService(ConnectivityManager.class);
   if(cm==null)throw new IllegalStateException("ConnectivityManager missing");
   baseline=cm.getActiveNetwork();
   stage="manager";manager=context.getSystemService("test_network");
   if(manager==null)throw new IllegalStateException("TestNetworkManager missing");
   stage="create_tun";Object tun;
   try{tun=manager.getClass().getMethod("createTunInterface",LinkAddress[].class).invoke(manager,(Object)new LinkAddress[0]);}
   catch(NoSuchMethodException e){tun=manager.getClass().getMethod("createTunInterface",java.util.Collection.class).invoke(manager,java.util.Collections.emptyList());}
   stage="descriptor";fd=(ParcelFileDescriptor)tun.getClass().getMethod("getFileDescriptor").invoke(tun);
   name=(String)tun.getClass().getMethod("getInterfaceName").invoke(tun);
   valid=fd!=null&&fd.getFileDescriptor().valid();
   iface=name!=null&&name.matches("testtun[0-9]+")&&NetworkInterface.getByName(name)!=null;
   if(!valid||!iface)throw new IllegalStateException("Unverified test interface");
   stage="baseline";
   if(find(cm,name)!=null)throw new IllegalStateException("Interface already registered");
   stage="setup";setupAttempted=true;
   // Empty LinkProperties, no explicit addresses, DNS or routes; never request internet capability.
   LinkProperties lp=new LinkProperties();lp.setInterfaceName(name);
   manager.getClass().getMethod("setupTestNetwork",LinkProperties.class,boolean.class,IBinder.class).invoke(manager,lp,true,lifetime);
   stage="observe";net=awaitNetwork(cm,name,3000);
   registered=net!=null;
   if(!registered)throw new IllegalStateException("Test network not observed");
   NetworkCapabilities nc=cm.getNetworkCapabilities(net);
   int transport=NetworkCapabilities.class.getField("TRANSPORT_TEST").getInt(null);
   isolated=nc!=null&&nc.hasTransport(transport)&&!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
   Network active=cm.getActiveNetwork();
   defaultSafe=!net.equals(active)&&Objects.equals(baseline,active);
  }catch(Exception e){error=stage+":"+type(e);}
  finally{
   // Resolve only the freshly created interface, even if setup threw after registration.
   if(setupAttempted&&manager!=null&&cm!=null&&name!=null){
    try{
     if(net==null)net=awaitNetwork(cm,name,1000);
     if(net!=null){
      manager.getClass().getMethod("teardownTestNetwork",Network.class).invoke(manager,net);
      teardown=true;
      gone=awaitGone(cm,net,name,2500);
     }
    }catch(Exception e){cleanupError="teardown:"+type(e);}
   }
   if(fd!=null)try{fd.close();closed=true;}catch(java.io.IOException e){cleanupError+=";close:IOException";}
   if(iface&&closed)try{
    long end=SystemClock.elapsedRealtime()+1500;
    do{removed=NetworkInterface.getByName(name)==null;if(removed)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);
   }catch(Exception e){cleanupError+=";interface:"+type(e);}
   // Keep the lifetime token alive through explicit teardown.
   java.lang.ref.Reference.reachabilityFence(lifetime);
  }
  return GatewayTunPolicy.networkVerdict(valid,iface,registered,isolated,defaultSafe,teardown,gone,closed,removed)
   +" | UID="+android.os.Process.myUid()+" | interface="+(name==null?"—":name)+" | network="+(net==null?"—":net.toString())
   +" | fd="+valid+" | present="+iface+" | registered="+registered+" | isolated="+isolated
   +" | defaultUnchanged="+defaultSafe+" | teardown="+teardown+" | networkGone="+gone+" | closed="+closed+" | removed="+removed
   +(error.isEmpty()?"":" | error="+error)+(cleanupError.isEmpty()?"":" | cleanupError="+cleanupError);
 }
 private static String type(Exception e){
  Throwable x=e instanceof InvocationTargetException&&e.getCause()!=null?e.getCause():e;
  return x.getClass().getSimpleName();
 }
 private static Network find(ConnectivityManager cm,String iface){
  for(Network n:cm.getAllNetworks()){
   LinkProperties lp=cm.getLinkProperties(n);
   if(lp!=null&&iface.equals(lp.getInterfaceName()))return n;
  }
  return null;
 }
 private static Network awaitNetwork(ConnectivityManager cm,String iface,long ms){
  long end=SystemClock.elapsedRealtime()+ms;
  do{Network n=find(cm,iface);if(n!=null)return n;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);
  return null;
 }
 private static boolean awaitGone(ConnectivityManager cm,Network n,String iface,long ms){
  long end=SystemClock.elapsedRealtime()+ms;
  do{
   if(cm.getNetworkCapabilities(n)==null&&find(cm,iface)==null)return true;
   SystemClock.sleep(50);
  }while(SystemClock.elapsedRealtime()<end);
  return false;
 }
}
