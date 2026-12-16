package pro.igla.vpn;

import android.content.Context;
import android.net.*;
import android.net.wifi.WifiManager;
import android.os.*;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.lang.reflect.*;
import java.net.*;
import java.util.Collection;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.BooleanSupplier;

/** Physical device, offline, manual hotspot, fixed UDP sink. Never forwards to Internet.
 * User expressly accepts normalization of unknown preference to false; no restore claim.
 * Physical isolation is a prerequisite, NOT an implemented atomic kill switch. */
final class GatewayOfflineUpstream {
 private static final Executor INLINE=Runnable::run;
 private final AtomicBoolean cancelled=new AtomicBoolean();
 private final CountDownLatch finished=new CountDownLatch(1);
 private boolean started;
 private final CountDownLatch coreReady=new CountDownLatch(1);
 private final AtomicReference<Boolean> coreResult=new AtomicReference<>();
 private ParcelFileDescriptor coreSource;
 private boolean coreLoaned,coreWindow,complex;
 synchronized ParcelFileDescriptor loanCore()throws Exception{
  if(!coreWindow||coreSource==null||coreLoaned||cancelled.get())throw new IllegalStateException("CORE_FD_NOT_READY");
  ParcelFileDescriptor result=ParcelFileDescriptor.dup(coreSource.getFileDescriptor());coreLoaned=true;return result;
 }
 ParcelFileDescriptor awaitCore()throws Exception{
  if(!coreReady.await(45000,TimeUnit.MILLISECONDS))throw new IllegalStateException("CORE_READY_TIMEOUT");
  return loanCore();
 }
 synchronized void completeCore(boolean ok){
  if(ok&&(!coreWindow||!coreLoaned))throw new IllegalStateException("CORE_NOT_LOANED");
  if(!coreResult.compareAndSet(null,ok))throw new IllegalStateException("CORE_ALREADY_COMPLETED");
 }
 synchronized void publishCore(ParcelFileDescriptor fd){coreSource=fd;coreWindow=true;coreReady.countDown();}
 synchronized void closeCoreWindow(){coreWindow=false;coreSource=null;coreReady.countDown();}

 synchronized boolean begin(){if(started||cancelled.get())return false;started=true;return true;}
 void cancelAndWait(){cancelled.set(true);boolean wait; synchronized(this){wait=started;}if(wait)try{finished.await(18,TimeUnit.SECONDS);}catch(InterruptedException e){Thread.currentThread().interrupt();}}
 private static Object call(Object target,String name,Class<?>[] types,Object... args)throws Exception{return target.getClass().getMethod(name,types).invoke(target,args);}
 private static Object callback(Class<?> type,InvocationHandler handler){return java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(p,m,a)->{
  switch(m.getName()){case "hashCode":return System.identityHashCode(p);case "equals":return p==a[0];case "toString":return "igla-offline-lab";default:return handler.invoke(p,m,a);}
 });}
 private static String[] ifaces(Object tm)throws Exception{return (String[])call(tm,"getTetheredIfaces",new Class<?>[0]);}
 private static boolean oneAp(Object tm){try{String[] a=ifaces(tm);return a!=null&&a.length==1&&"ap0".equals(a[0]);}catch(Exception e){return false;}}
 private static boolean stopped(Object tm){try{String[] a=ifaces(tm);return a!=null&&a.length==0;}catch(Exception e){return false;}}
 private static boolean await(BooleanSupplier predicate,long ms){long end=SystemClock.elapsedRealtime()+ms;do{if(predicate.getAsBoolean())return true;SystemClock.sleep(100);}while(SystemClock.elapsedRealtime()<end);return false;}
 private static Network find(ConnectivityManager cm,String iface){
  if(cm==null||iface==null)return null;
  for(Network n:cm.getAllNetworks()){LinkProperties lp=cm.getLinkProperties(n);if(lp!=null&&iface.equals(lp.getInterfaceName()))return n;}return null;
 }
 private static boolean gone(String iface){try{return iface==null||NetworkInterface.getByName(iface)==null;}catch(Exception e){return false;}}
 private static String failure(String check,Exception e){return check+"_ERROR_"+e.getClass().getSimpleName().toUpperCase(java.util.Locale.ROOT);}
 private static String radios(Context shell,WifiManager wifi,ConnectivityManager cm,String owned,boolean allowLocalAp){
  String check="AIRPLANE_SETTING";
  try{
   String airplane=GatewaySystemDiagnostics.airplaneSetting();
   if(!"1".equals(airplane))return "0".equals(airplane)?"AIRPLANE_OFF":"AIRPLANE_READ_"+airplane;
   check="WIFI_STA_STATE";
   if(wifi==null)return "WIFI_MANAGER_UNAVAILABLE";
   int wifiState=wifi.getWifiState();
   if(wifiState!=WifiManager.WIFI_STATE_DISABLED)return "WIFI_STA_NOT_DISABLED_STATE_"+wifiState;
   check="BLUETOOTH_SETTING";
   String bluetooth=GatewaySystemDiagnostics.bluetoothSetting();
   if(!"0".equals(bluetooth))return "1".equals(bluetooth)?"BLUETOOTH_ON":"BLUETOOTH_READ_"+bluetooth;
   check="ACTIVE_NETWORK";
   Network active=cm.getActiveNetwork();
   if(active!=null)return "DEFAULT_NETWORK_PRESENT";
   check="NETWORK_INVENTORY";
   int localApCount=0,ownedCount=0;
   for(Network n:cm.getAllNetworks()){
    check="NETWORK_CAPABILITIES";
    NetworkCapabilities caps=cm.getNetworkCapabilities(n);
    check="NETWORK_LINK_PROPERTIES";
    LinkProperties lp=cm.getLinkProperties(n);
    if(caps==null||lp==null)return "FOREIGN_NETWORK_UNVERIFIED";
    if(owned!=null&&owned.equals(lp.getInterfaceName())&&caps.hasTransport(7)&&!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)){
     if(++ownedCount>1)return "DUPLICATE_TEST_NETWORK";
     continue;
    }
    if(GatewayOfflineInventory.localAp(caps,lp,allowLocalAp,false)){
     if(++localApCount>1)return "DUPLICATE_LOCAL_AP";
     continue;
    }
    return "FOREIGN_NETWORK_PRESENT";
   }
   return "OFFLINE";
  }catch(Exception e){return failure(check,e);}
 }
 private void requireOffline(Context shell,WifiManager wifi,ConnectivityManager cm,String owned,Object tm)throws Exception{
  if(cancelled.get())throw new IllegalStateException("CANCELLED");
  String state=radios(shell,wifi,cm,owned,oneAp(tm));if(!"OFFLINE".equals(state))throw new IllegalStateException(state);
 }
 private static String reason(Exception e){
  Throwable t=e instanceof InvocationTargetException&&e.getCause()!=null?e.getCause():e;
  String s=t.getMessage();return t.getClass().getSimpleName()+(s!=null&&s.matches("[A-Z0-9_ ]{1,120}")?":"+s:"");
 }
 private static String result(String status,boolean mutated,boolean reset,boolean cleanup,String detail){
  return status+" | readOnly="+(!mutated)+" | preferenceMutationAttempted="+mutated+" | preferenceResetAck="+reset
    +" | preferenceRestoreVerified=false | cleanupComplete="+cleanup+" | vpnForwarding=false | killSwitchVerified=false | gatewayEnabled=false"+detail;
 }
 String run(Context context,boolean recovery){
  if(!begin())return "FAIL_OFFLINE_SESSION";
  try{return execute(context,recovery,false);}finally{closeCoreWindow();finished.countDown();}
 }
 String runComplex(Context context){complex=true;return runXray(context);}
 String runXray(Context context){
  if(!begin())return "FAIL_OFFLINE_SESSION";
  try{return execute(context,false,true);}finally{closeCoreWindow();finished.countDown();}
 }
 private String execute(Context context,boolean recovery,boolean xray){
  if(context==null||!GatewayOfflinePolicy.enabled()||android.os.Process.myUid()!=2000)return result("FAIL_OFFLINE_POLICY",false,false,true,"");
  for(String p:new String[]{"MANAGE_TEST_NETWORKS","TETHER_PRIVILEGED","NETWORK_SETTINGS"})if(context.checkSelfPermission("android.permission."+p)!=0)return result("FAIL_OFFLINE_PERMISSION",false,false,true,"");
  Object tm=null,tnm=null,evt=null;Class<?> evtType=null;
  ConnectivityManager cm=null;WifiManager wifi=null;Context shell=null;
  ParcelFileDescriptor tun=null;String iface=null;Network net=null;Binder life=new Binder();
  ConnectivityManager.NetworkCallback lease=null;
  AtomicReference<Network> leased=new AtomicReference<>(),upstream=new AtomicReference<>();
  AtomicBoolean lost=new AtomicBoolean(),seen=new AtomicBoolean();
  AtomicInteger clients=new AtomicInteger(-1),changes=new AtomicInteger();
  boolean registered=false,leaseRequested=false,mutated=false,reset=false,tetherStopped=false,leaseReleased=true,netGone=true,fdClosed=true,ifaceGone=true,callbackClosed=true;
  boolean selected=false,received=false,stable=false,baselineOffline=false,finalOffline=false;
  int discarded=0,packetBytes=0,preCorePackets=0;boolean preCoreNonce=false;String error="",stage="offline_preflight",observed="none",actual="none",wifiSource="none",preflightState="not_checked",finalState="not_checked",wifiShellError="none",baselineInventory="inventoryStatus=NOT_CHECKED",finalInventory="inventoryStatus=NOT_CHECKED",baselineRoutes="routeInventory=NOT_CHECKED",finalRoutes="routeInventory=NOT_CHECKED",tetherBaseline="not_checked";
  try{
   stage="shell_context";shell=GatewayUpstreamExperiment.shellContext(context);
   stage="connectivity_manager";cm=shell.getSystemService(ConnectivityManager.class);if(cm==null)throw new IllegalStateException("CONNECTIVITY_UNAVAILABLE");
   stage="wifi_manager";
   try{wifi=shell.getSystemService(WifiManager.class);if(wifi!=null)wifiSource="shell";}catch(RuntimeException e){wifiShellError=e.getClass().getSimpleName();}
   // Some vendor WifiManager wrappers require the original application Context.
   // The process still runs as UID 2000; only a read-only getWifiState is used.
   if(wifi==null){wifi=context.getSystemService(WifiManager.class);if(wifi!=null)wifiSource="original";}
   if(wifi==null)throw new IllegalStateException("WIFI_MANAGER_UNAVAILABLE");
   stage="tethering_manager";tm=shell.getSystemService("tethering");if(tm==null)throw new IllegalStateException("TETHERING_UNAVAILABLE");
   stage="test_network_manager";tnm=context.getSystemService("test_network");if(tnm==null)throw new IllegalStateException("TEST_NETWORK_UNAVAILABLE");
   stage="offline_radios";preflightState=radios(shell,wifi,cm,null,oneAp(tm));
   // Collect independent diagnostic evidence even when the guard fails.
   baselineInventory=GatewayOfflineInventory.inspect(cm,null,oneAp(tm));
   baselineRoutes=GatewaySystemDiagnostics.offlineRouteInventory(null);
   try{String[] a=ifaces(tm);tetherBaseline=a==null?"unknown":"count_"+a.length+"_ap0_"+(a.length==1&&"ap0".equals(a[0]));}catch(Exception e){tetherBaseline="ERROR_"+e.getClass().getSimpleName();}
   if(cancelled.get())throw new IllegalStateException("CANCELLED");
   if(!"OFFLINE".equals(preflightState))throw new IllegalStateException(preflightState);
   stage="offline_routes";if(!GatewaySystemDiagnostics.offlineRoutes(null))throw new IllegalStateException("DEFAULT_ROUTES_UNVERIFIED");
   requireOffline(shell,wifi,cm,null,tm);
   baselineOffline=true;
   if(recovery){
    if(!stopped(tm)&&!oneAp(tm))throw new IllegalStateException("UNEXPECTED_DOWNSTREAM");
    // Recovery only normalizes the explicitly consented preference. Never claims original state.
    mutated=true;call(tm,"stopTethering",new Class<?>[]{int.class},0);
    final Object manager=tm;tetherStopped=await(()->stopped(manager),8000);
    if(!tetherStopped)throw new IllegalStateException("STOP_UNVERIFIED");
    call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},false);reset=true;
   }else{
    stage="manual_hotspot";
    if(!oneAp(tm))throw new IllegalStateException("EXACTLY_AP0_REQUIRED");
    evtType=Class.forName("android.net.TetheringManager$TetheringEventCallback");
    evt=callback(evtType,(p,m,a)->{
     if("onUpstreamChanged".equals(m.getName())){upstream.set((Network)a[0]);seen.set(true);changes.incrementAndGet();}
     else if("onClientsChanged".equals(m.getName())&&a!=null&&a.length==1&&a[0] instanceof Collection)clients.set(((Collection<?>)a[0]).size());
     return null;
    });
    callbackClosed=false;call(tm,"registerTetheringEventCallback",new Class<?>[]{Executor.class,evtType},INLINE,evt);
    if(!await(()->seen.get()&&clients.get()>=0,4000)||upstream.get()!=null||clients.get()!=1)throw new IllegalStateException("ONE_CLIENT_AND_NO_UPSTREAM_REQUIRED");
    stage="create_tun";
    LinkAddress addr=LinkAddress.class.getConstructor(String.class).newInstance("192.0.2.2/24");Object u;
    try{u=call(tnm,"createTunInterface",new Class<?>[]{LinkAddress[].class},(Object)new LinkAddress[]{addr});}
    catch(NoSuchMethodException e){u=call(tnm,"createTunInterface",new Class<?>[]{java.util.Collection.class},java.util.Collections.singletonList(addr));}
    tun=(ParcelFileDescriptor)call(u,"getFileDescriptor",new Class<?>[0]);iface=(String)call(u,"getInterfaceName",new Class<?>[0]);fdClosed=false;ifaceGone=false;
    if(tun==null||!tun.getFileDescriptor().valid()||!GatewayTunPolicy.testInterface(iface))throw new IllegalStateException("INVALID_TUN");
    LinkProperties lp=new LinkProperties();lp.setInterfaceName(iface);call(lp,"addLinkAddress",new Class<?>[]{LinkAddress.class},addr);
    Class<?> route=Class.forName("android.net.RouteInfo"),prefix=Class.forName("android.net.IpPrefix");
    Object dst=prefix.getConstructor(String.class).newInstance("0.0.0.0/0");
    call(lp,"addRoute",new Class<?>[]{route},route.getConstructor(prefix,InetAddress.class,String.class).newInstance(dst,InetAddress.getByName("192.0.2.1"),iface));
    stage="lease";
    NetworkSpecifier spec=(NetworkSpecifier)Class.forName("android.net.TestNetworkSpecifier").getConstructor(String.class).newInstance(iface);
    NetworkRequest req=new NetworkRequest.Builder().clearCapabilities().addTransportType(7).setNetworkSpecifier(spec).build();
    lease=new ConnectivityManager.NetworkCallback(){
     @Override public void onAvailable(Network n){leased.set(n);}
     @Override public void onLost(Network n){if(n.equals(leased.get()))lost.set(true);}
    };
    leaseRequested=true;leaseReleased=false;cm.requestNetwork(req,lease);
    stage="register";registered=true;netGone=false;
    call(tnm,"setupTestNetwork",new Class<?>[]{LinkProperties.class,boolean.class,IBinder.class},lp,true,life);
    final ConnectivityManager mgr=cm;final String name=iface;
    if(!await(()->find(mgr,name)!=null,4000))throw new IllegalStateException("TEST_NETWORK_NOT_FOUND");
    net=find(cm,iface);final Network owned=net;observed=net.toString();
    if(!await(()->owned.equals(leased.get())&&!lost.get(),4000))throw new IllegalStateException("LEASE_UNAVAILABLE");
    stage="selection";
    requireOffline(shell,wifi,cm,iface,tm);
    if(!GatewaySystemDiagnostics.offlineRoutes(iface)||!oneAp(tm)||clients.get()!=1||upstream.get()!=null)throw new IllegalStateException("BASELINE_CHANGED");
    // The user has explicitly accepted resetting the unknown original preference to false.
    // Mark mutation before the binder call, so a partially applied call triggers cleanup.
    mutated=true;call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},true);
    long selectionDeadline=SystemClock.elapsedRealtime()+10000;
    while(SystemClock.elapsedRealtime()<selectionDeadline){
     requireOffline(shell,wifi,cm,iface,tm);
     if(lost.get()||!owned.equals(leased.get())||!oneAp(tm)||clients.get()!=1)throw new IllegalStateException("SELECTION_GUARD_CHANGED");
     Network current=upstream.get();if(owned.equals(current)){selected=true;break;}
     if(current!=null)throw new IllegalStateException("FOREIGN_UPSTREAM");
     SystemClock.sleep(100);
    }
    actual=upstream.get()==null?"none":upstream.get().toString();
    if(!selected)throw new IllegalStateException("TEST_UPSTREAM_NOT_SELECTED");
    stage="client_udp";
    android.util.Log.i("IglaGatewayProbe","OFFLINE_UPSTREAM_SELECTED network="+owned+" iface="+iface+" downstream=ap0");
    if(xray){
     if(!complex){
     stage="xray_precore_udp";
     // Observe one request before handing off the FD. The laptop retries on the same socket.
     byte[] probe=new byte[4096];StructPollfd check=new StructPollfd();check.fd=tun.getFileDescriptor();check.events=(short)OsConstants.POLLIN;
     long probeDeadline=SystemClock.elapsedRealtime()+12000;
     while(SystemClock.elapsedRealtime()<probeDeadline){
      requireOffline(shell,wifi,cm,iface,tm);
      if(lost.get()||!owned.equals(leased.get())||!owned.equals(upstream.get())||!oneAp(tm)||clients.get()!=1||!GatewaySystemDiagnostics.offlineRoutes(iface))throw new IllegalStateException("PRECORE_GUARD_CHANGED");
      if(Os.poll(new StructPollfd[]{check},200)>0&&(check.revents&OsConstants.POLLIN)!=0){
       int n=Os.read(tun.getFileDescriptor(),probe,0,probe.length);preCorePackets++;
       if(GatewayOfflinePolicy.xrayRequest(probe,n)){preCoreNonce=true;packetBytes=n;break;}
      }
     }
     }
     // Still start the core if no marker was observed: the client may start late.
     stage=complex?"complex_client":"xray_client_udp";publishCore(tun);
     long deadline=SystemClock.elapsedRealtime()+(complex?300000:75000);
     while(SystemClock.elapsedRealtime()<deadline){
      requireOffline(shell,wifi,cm,iface,tm);
      if(lost.get()||!owned.equals(leased.get())||!owned.equals(upstream.get())||!oneAp(tm)||clients.get()!=1||!GatewaySystemDiagnostics.offlineRoutes(iface))throw new IllegalStateException("CORE_GUARD_CHANGED");
      Boolean completed=coreResult.get();
      if(completed!=null){received=completed;break;}
      SystemClock.sleep(100);
     }
     closeCoreWindow();
    }else{
    byte[] buf=new byte[4096];StructPollfd poll=new StructPollfd();poll.fd=tun.getFileDescriptor();poll.events=(short)OsConstants.POLLIN;
    long deadline=SystemClock.elapsedRealtime()+40000;
    while(SystemClock.elapsedRealtime()<deadline){
     requireOffline(shell,wifi,cm,iface,tm);
     if(lost.get()||!owned.equals(leased.get())||!owned.equals(upstream.get())||!oneAp(tm)||clients.get()!=1)throw new IllegalStateException("UPSTREAM_OR_CLIENT_CHANGED");
     if(SystemClock.elapsedRealtime()>=deadline)break;
     if(Os.poll(new StructPollfd[]{poll},200)>0&&(poll.revents&OsConstants.POLLIN)!=0){
      int n=Os.read(tun.getFileDescriptor(),buf,0,buf.length);
      if(GatewayOfflinePolicy.matches(buf,n)){received=true;packetBytes=n;break;}else discarded++;
     }
    }
    }
    requireOffline(shell,wifi,cm,iface,tm);
    stable=owned.equals(upstream.get())&&!lost.get()&&owned.equals(leased.get())&&oneAp(tm)&&clients.get()==1&&GatewaySystemDiagnostics.offlineRoutes(iface);
    if(!received||!stable)throw new IllegalStateException(!stable?"FINAL_GUARD_CHANGED":xray?"CORE_EXCHANGE_FAILED":"NO_MATCHING_CLIENT_UDP");
    // Raw mode remains a sink. Xray mode accepts only the fixed loopback fixture.
   }
  }catch(Exception e){error=stage+":"+reason(e);}
  finally{
   closeCoreWindow();
   if(mutated&&tm!=null){
    final Object manager=tm;
    try{call(tm,"stopTethering",new Class<?>[]{int.class},0);tetherStopped=await(()->stopped(manager),8000);}catch(Exception e){error+=";stop:"+reason(e);}
    if(!tetherStopped)error+=";stop:UNVERIFIED";
    // Stop before normalization, release, or teardown. Even if stop fails, remove owned state.
    if(!reset)try{call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},false);reset=true;}catch(Exception e){error+=";reset:"+reason(e);}
   }
   if(evt!=null&&tm!=null)try{call(tm,"unregisterTetheringEventCallback",new Class<?>[]{evtType},evt);callbackClosed=true;}catch(Exception e){error+=";callback:"+reason(e);}
   if(leaseRequested&&cm!=null&&lease!=null)try{cm.unregisterNetworkCallback(lease);leaseReleased=true;}catch(Exception e){error+=";lease:"+reason(e);}
   if(registered&&tnm!=null&&cm!=null)try{
    final ConnectivityManager mgr=cm;final String name=iface;Network cleanup=net==null?find(cm,iface):net;
    if(cleanup!=null)call(tnm,"teardownTestNetwork",new Class<?>[]{Network.class},cleanup);
    netGone=await(()->find(mgr,name)==null,2500);
   }catch(Exception e){error+=";network:"+reason(e);}
   if(tun!=null)try{tun.close();fdClosed=true;final String name=iface;ifaceGone=await(()->gone(name),2500);}catch(Exception e){error+=";tun:"+reason(e);}
   if(shell!=null&&cm!=null&&wifi!=null){
    // After a mutated experiment the AP must be stopped; wait for its NetworkAgent to disappear.
    if(mutated&&tetherStopped){final ConnectivityManager mgr=cm;await(()->find(mgr,"ap0")==null,2500);}
    boolean allowLocalAp=!mutated&&oneAp(tm);
    finalState=radios(shell,wifi,cm,null,allowLocalAp);finalOffline="OFFLINE".equals(finalState)&&GatewaySystemDiagnostics.offlineRoutes(null);
    finalInventory=GatewayOfflineInventory.inspect(cm,null,allowLocalAp);
    finalRoutes=GatewaySystemDiagnostics.offlineRouteInventory(null);
   }
   java.lang.ref.Reference.reachabilityFence(life);
  }
  boolean cleanup=GatewayOfflinePolicy.cleanup(mutated,tetherStopped,reset,leaseReleased,netGone,fdClosed,ifaceGone,callbackClosed);
  boolean pass=cleanup&&finalOffline&&error.isEmpty()&&(recovery?reset&&tetherStopped:baselineOffline&&selected&&received&&stable);
  String verdict=pass?(recovery?"PASS_OFFLINE_RESET":xray?"PASS_OFFLINE_XRAY_UDP":"PASS_OFFLINE_CLIENT_UDP"):(recovery?"FAIL_OFFLINE_RESET":xray?"FAIL_OFFLINE_XRAY_UDP":"FAIL_OFFLINE_CLIENT_UDP");
  if(complex)verdict=pass?"PASS_OFFLINE_COMPLEX":"FAIL_OFFLINE_COMPLEX";
  return result(verdict,mutated,reset,cleanup," | offlineBaseline="+baselineOffline+" | offlineFinal="+finalOffline
   +" | preflightState="+preflightState+" | finalState="+finalState+" | radioSettingSource=shell_settings_get | wifiManagerSource="+wifiSource+" | wifiShellError="+wifiShellError
   +" | selected="+selected+" | selectionStable="+stable+" | ownedNetId="+observed+" | actualNetId="+actual+" | externalUdpMarker="+(!xray&&received)+" | packetBytes="+packetBytes+" | discardedPackets="+discarded+" | upstreamEvents="+changes.get()+" | clients="+clients.get()
   +" | tetherStopped="+tetherStopped+" | leaseReleased="+leaseReleased+" | networkGone="+netGone+" | fdClosed="+fdClosed+" | ifaceGone="+ifaceGone+" | callbackClosed="+callbackClosed
   +" | xrayFixture="+xray+" | preCorePackets="+preCorePackets+" | preCoreNonce="+preCoreNonce+" | coreCompleted="+Boolean.TRUE.equals(coreResult.get())+" | externalClientDatapathVerified=false | physicalIsolationRequired=true | originalPreferenceUnknown=true"+(error.isEmpty()?"":" | error="+error)
   +"\nДо теста: "+baselineInventory+" | "+baselineRoutes+" | tetherBaseline="+tetherBaseline
   +"\nПосле теста: "+finalInventory+" | "+finalRoutes);
 }
}
