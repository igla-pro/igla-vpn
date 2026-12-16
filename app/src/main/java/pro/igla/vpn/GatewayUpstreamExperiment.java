package pro.igla.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.os.Binder;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.lang.reflect.*;
import java.net.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.BooleanSupplier;

/** Test-only fixed experiment. No physical hotspot, no external clients, no VPN engine.
 * Wi-Fi fallback observes actual connected clients and never invents client traffic.
 * Only a fresh disposable AOSP emulator with explicitly built fixture may run this. */
final class GatewayUpstreamExperiment {
 private static final Executor INLINE=Runnable::run;
 private static final int ETHERNET=5,WIFI=0;
 // Public, disposable CI fixture credentials; never used by production.
 private static final String QA_SSID="igla-gateway-qa",QA_PSK="igla-qa-only-2026";
 private static Object call(Object target,String name,Class<?>[] types,Object... values)throws Exception{
  return target.getClass().getMethod(name,types).invoke(target,values);
 }
 private static Object cb(Class<?> type,InvocationHandler handler){
  return java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(p,m,a)->{
   if(m.getName().equals("hashCode"))return System.identityHashCode(p);
   if(m.getName().equals("equals"))return p==a[0];
   if(m.getName().equals("toString"))return "igla-qa-"+type.getSimpleName();
   return handler.invoke(p,m,a);
  });
 }
 private static boolean waitFor(BooleanSupplier check,long ms){
  long end=SystemClock.elapsedRealtime()+ms;
  do{if(check.getAsBoolean())return true;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);
  return false;
 }
 private static String[] ifaces(Object tm)throws Exception{return (String[])call(tm,"getTetheredIfaces",new Class<?>[0]);}
 private static boolean only(Object tm,String name){
  try{String[] v=ifaces(tm);return v!=null&&(name==null?v.length==0:v.length==1&&name.equals(v[0]));}
  catch(Exception e){android.util.Log.e("IglaGatewayProbe","Tethered interface observation failed",e);return false;}
 }
 private static String soleDownstream(Object tm){
  try{String[] a=ifaces(tm);return a!=null&&a.length==1&&a[0]!=null&&a[0].matches("[a-zA-Z0-9_-]{1,15}")?a[0]:null;}catch(Exception e){return null;}
 }
 private static Network find(ConnectivityManager cm,String iface){
  for(Network n:cm.getAllNetworks()){LinkProperties lp=cm.getLinkProperties(n);if(lp!=null&&iface.equals(lp.getInterfaceName()))return n;}return null;
 }
 private static boolean gone(String name){try{return name!=null&&NetworkInterface.getByName(name)==null;}catch(Exception e){return false;}}
 private static ParcelFileDescriptor fd(Object iface)throws Exception{return (ParcelFileDescriptor)call(iface,"getFileDescriptor",new Class<?>[0]);}
 private static String name(Object iface)throws Exception{return (String)call(iface,"getInterfaceName",new Class<?>[0]);}
 private static String err(Exception e){return GatewayNetworkProbe.describe(e);}
 // In Android 15 createPackageContext inherits the container's opPackageName.
 // Construct a standalone app context from the real installed shell LoadedApk.
 // Only the already-authorized shell process may do this; no UID substitution.
 private static Context shellContext(Context context)throws Exception{
  if(android.os.Process.myUid()!=2000)throw new SecurityException("Shell process required");
  android.content.pm.ApplicationInfo info=context.getPackageManager().getApplicationInfo("com.android.shell",0);
  if(info.uid!=android.os.Process.myUid())throw new SecurityException("Shell package UID mismatch");
  Context installed=context.createPackageContext(info.packageName,0);
  Class<?> impl=Class.forName("android.app.ContextImpl"),threadType=Class.forName("android.app.ActivityThread"),loadedType=Class.forName("android.app.LoadedApk");
  if(!impl.isInstance(installed))throw new IllegalStateException("Unexpected shell context class");
  Field pkg=impl.getDeclaredField("mPackageInfo"),thread=impl.getDeclaredField("mMainThread");pkg.setAccessible(true);thread.setAccessible(true);
  Method create=impl.getDeclaredMethod("createAppContext",threadType,loadedType);create.setAccessible(true);
  Context shell=(Context)create.invoke(null,thread.get(installed),pkg.get(installed));
  if(shell==null||shell.getApplicationInfo().uid!=2000||!info.packageName.equals(shell.getPackageName())||!info.packageName.equals(shell.getOpPackageName())||shell.getAttributionSource().getUid()!=2000||!info.packageName.equals(shell.getAttributionSource().getPackageName()))throw new SecurityException("Standalone shell attribution verification failed");
  android.util.Log.i("IglaGatewayProbe","UPSTREAM_SHELL_CONTEXT uid=2000 package="+shell.getPackageName()+" op="+shell.getOpPackageName());
  return shell;
 }
 static String run(Context context){
  if(!BuildConfig.QA_GATEWAY_UPSTREAM||Build.VERSION.SDK_INT!=35||
     !("ranchu".equals(Build.HARDWARE)||"goldfish".equals(Build.HARDWARE))||
     !("userdebug".equals(Build.TYPE)||"eng".equals(Build.TYPE))||
     android.os.Process.myUid()!=2000||context==null)return "FAIL_QA_ONLY";
  for(String p:new String[]{"MANAGE_TEST_NETWORKS","NETWORK_SETTINGS","TETHER_PRIVILEGED"})
   if(context.checkSelfPermission("android.permission."+p)!=0)return "FAIL_PERMISSION_"+p;
  Object tm=null,em=null,tnm=null,request=null,event=null;Class<?> eventType=null;
  ParcelFileDescriptor tun=null,tap=null;String up=null,down=null,stage="baseline",error="";
  ConnectivityManager cm=null,leaseManager=null;ConnectivityManager.NetworkCallback lease=null;Network net=null;Binder lifetime=new Binder();
  AtomicReference<Network> leased=new AtomicReference<>();AtomicBoolean leaseLost=new AtomicBoolean();boolean leaseHeld=false,leaseReleased=false,selectionStable=false,leaseRequested=false;
  boolean resetNeeded=false,includeNeeded=false,startAttempted=false,selected=false,udp=false,stopped=false,reset=false,tapRemoved=false,tunRemoved=false,netGone=false;
  AtomicReference<Network> upstream=new AtomicReference<>();AtomicBoolean seenUpstream=new AtomicBoolean();
  AtomicInteger clients=new AtomicInteger();boolean wifi=false,externalUdp=false;int tetherType=ETHERNET;
  Object wifiManager=null,previousAp=null;Class<?> apType=null;boolean apChanged=false,apRestored=false;
  try{
   tm=context.getSystemService("tethering");em=context.getSystemService("ethernet");tnm=context.getSystemService("test_network");cm=context.getSystemService(ConnectivityManager.class);
   android.util.Log.i("IglaGatewayProbe","Fixture baseline: tethering="+(tm!=null)+" ethernet="+(em!=null)
    +" testNetwork="+(tnm!=null)+" connectivity="+(cm!=null)
    +" ethernetFeature="+context.getPackageManager().hasSystemFeature("android.hardware.ethernet")
    +" usbHostFeature="+context.getPackageManager().hasSystemFeature("android.hardware.usb.host"));
   if(tm==null)throw new IllegalStateException("TetheringManager unavailable");
   if(tnm==null)throw new IllegalStateException("TestNetworkManager unavailable");
   if(cm==null)throw new IllegalStateException("ConnectivityManager unavailable");
   wifi=em==null;tetherType=wifi?WIFI:ETHERNET;
   android.util.Log.i("IglaGatewayProbe","UPSTREAM_PATH type="+(wifi?"wifi":"ethernet")+" wifiManager="+(context.getSystemService("wifi")!=null));
   if(wifi&&context.getSystemService("wifi")==null)throw new IllegalStateException("No downstream manager");
   stage="baseline_tethered_ifaces";
   String[] baselineIfaces=ifaces(tm);
   if(baselineIfaces==null||baselineIfaces.length!=0)throw new IllegalStateException("Fixture requires idle tethering: "+java.util.Arrays.toString(baselineIfaces));
   for(Network n:cm.getAllNetworks()){LinkProperties lp=cm.getLinkProperties(n);if(lp!=null&&lp.getInterfaceName()!=null&&lp.getInterfaceName().matches("test(tun|tap)[0-9]+"))throw new IllegalStateException("Existing test network");}
   // No getter exists: establish a known baseline only in the fresh disposable VM.
   stage="baseline_preference";resetNeeded=true;call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},false);
   if(!wifi){stage="baseline_test_interfaces";includeNeeded=true;call(em,"setIncludeTestInterfaces",new Class<?>[]{boolean.class},false);}
   stage="create_upstream";
   LinkAddress addr=LinkAddress.class.getConstructor(String.class).newInstance("192.0.2.2/24");
   Object u;
   try{u=call(tnm,"createTunInterface",new Class<?>[]{LinkAddress[].class},(Object)new LinkAddress[]{addr});}
   catch(NoSuchMethodException e){u=call(tnm,"createTunInterface",new Class<?>[]{java.util.Collection.class},java.util.Collections.singletonList(addr));}
   tun=fd(u);up=name(u);
   if(tun==null||!tun.getFileDescriptor().valid()||!GatewayTunPolicy.testInterface(up))throw new IllegalStateException("Invalid upstream");
   LinkProperties lp=new LinkProperties();lp.setInterfaceName(up);call(lp,"addLinkAddress",new Class<?>[]{LinkAddress.class},addr);
   Class<?> routeType=Class.forName("android.net.RouteInfo"),prefixType=Class.forName("android.net.IpPrefix");
   Object prefix=prefixType.getConstructor(String.class).newInstance("0.0.0.0/0");
   Object route=routeType.getConstructor(prefixType,InetAddress.class,String.class).newInstance(prefix,InetAddress.getByName("192.0.2.1"),up);
   call(lp,"addRoute",new Class<?>[]{routeType},route);
   // A passive tethering observer does not keep a TEST network alive. Request
   // only this TestNetworkSpecifier under the actual shell package attribution.
   stage="request_upstream_lease";
   Context shell=shellContext(context);
   if(wifi){
    stage="configure_lab_hotspot";wifiManager=shell.getSystemService("wifi");
    if(wifiManager==null)throw new IllegalStateException("Shell WifiManager unavailable");
    apType=Class.forName("android.net.wifi.SoftApConfiguration");
    previousAp=call(wifiManager,"getSoftApConfiguration",new Class<?>[0]);
    if(previousAp==null)throw new IllegalStateException("Cannot restore original SoftAP configuration");
    Object apBuilder=Class.forName("android.net.wifi.SoftApConfiguration$Builder").getConstructor().newInstance();
    call(apBuilder,"setSsid",new Class<?>[]{String.class},QA_SSID);
    call(apBuilder,"setPassphrase",new Class<?>[]{String.class,int.class},QA_PSK,1);
    call(apBuilder,"setBand",new Class<?>[]{int.class},1);
    Object labAp=call(apBuilder,"build",new Class<?>[0]);apChanged=true;
    if(!Boolean.TRUE.equals(call(wifiManager,"setSoftApConfiguration",new Class<?>[]{apType},labAp)))throw new IllegalStateException("Lab SoftAP configuration rejected");
    Object currentAp=call(wifiManager,"getSoftApConfiguration",new Class<?>[0]);
    if(!QA_SSID.equals(call(currentAp,"getSsid",new Class<?>[0])))throw new IllegalStateException("Lab SoftAP SSID not applied");
    android.util.Log.i("IglaGatewayProbe","UPSTREAM_LAB_AP_READY ssid="+QA_SSID);
   }
   stage="request_upstream_lease";
   leaseManager=shell.getSystemService(ConnectivityManager.class);
   if(leaseManager==null)throw new IllegalStateException("Shell ConnectivityManager unavailable");
   android.net.NetworkSpecifier spec=(android.net.NetworkSpecifier)Class.forName("android.net.TestNetworkSpecifier").getConstructor(String.class).newInstance(up);
   android.net.NetworkRequest nr=new android.net.NetworkRequest.Builder().clearCapabilities().addTransportType(7).setNetworkSpecifier(spec).build();
   lease=new ConnectivityManager.NetworkCallback(){
    @Override public void onAvailable(Network n){leased.set(n);android.util.Log.i("IglaGatewayProbe","UPSTREAM_LEASE_AVAILABLE network="+n);}
    @Override public void onLost(Network n){if(n.equals(leased.get()))leaseLost.set(true);android.util.Log.i("IglaGatewayProbe","UPSTREAM_LEASE_LOST network="+n);}
   };
   leaseManager.requestNetwork(nr,lease);leaseRequested=true;
   stage="register_upstream";
   call(tnm,"setupTestNetwork",new Class<?>[]{LinkProperties.class,boolean.class,android.os.IBinder.class},lp,true,lifetime);
   long end=SystemClock.elapsedRealtime()+5000;do{net=find(cm,up);if(net!=null)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);
   if(net==null)throw new IllegalStateException("Upstream not registered");
   final Network owned=net;leaseHeld=waitFor(()->owned.equals(leased.get())&&!leaseLost.get(),4000);
   if(!leaseHeld)throw new IllegalStateException("Owned TEST lease unavailable");
   if(!wifi){
   stage="create_downstream";
   Object d=call(tnm,"createTapInterface",new Class<?>[0]);tap=fd(d);down=name(d);
   if(tap==null||!tap.getFileDescriptor().valid()||!down.matches("testtap[0-9]+"))throw new IllegalStateException("Invalid test TAP");
   call(em,"setIncludeTestInterfaces",new Class<?>[]{boolean.class},true);
   Class<?> ec=Class.forName("android.net.EthernetManager$TetheredInterfaceCallback");
   AtomicReference<String> available=new AtomicReference<>();
   Object ethernetCallback=cb(ec,(p,m,a)->{if(m.getName().equals("onAvailable"))available.set((String)a[0]);return null;});
   request=call(em,"requestTetheredInterface",new Class<?>[]{Executor.class,ec},INLINE,ethernetCallback);
   if(!waitFor(()->available.get()!=null,10000)||!down.equals(available.get()))throw new IllegalStateException("Not our test TAP: "+available.get());
   }
   stage="observe_and_start";
   eventType=Class.forName("android.net.TetheringManager$TetheringEventCallback");
   event=cb(eventType,(p,m,a)->{if(m.getName().equals("onUpstreamChanged")){upstream.set((Network)a[0]);seenUpstream.set(true);android.util.Log.i("IglaGatewayProbe","UPSTREAM_SELECTION actual="+a[0]);}else if(m.getName().equals("onClientsChanged")&&a!=null&&a.length==1&&a[0] instanceof java.util.Collection){clients.set(((java.util.Collection<?>)a[0]).size());android.util.Log.i("IglaGatewayProbe","UPSTREAM_CLIENT_COUNT "+clients.get());}return null;});
   call(tm,"registerTetheringEventCallback",new Class<?>[]{Executor.class,eventType},INLINE,event);
   if(!waitFor(seenUpstream::get,5000))throw new IllegalStateException("No baseline callback");
   if(upstream.get()!=null||!only(tm,null))throw new IllegalStateException("Unexpected baseline upstream or tethering");
   call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},true);
   Class<?> reqType=Class.forName("android.net.TetheringManager$TetheringRequest"),builderType=Class.forName("android.net.TetheringManager$TetheringRequest$Builder");
   Object builder=builderType.getConstructor(int.class).newInstance(tetherType);
   call(builder,"setShouldShowEntitlementUi",new Class<?>[]{boolean.class},false);
   Object req=call(builder,"build",new Class<?>[0]);
   Class<?> sc=Class.forName("android.net.TetheringManager$StartTetheringCallback");AtomicInteger start=new AtomicInteger(-1);
   Object startCb=cb(sc,(p,m,a)->{if(m.getName().equals("onTetheringStarted"))start.set(0);if(m.getName().equals("onTetheringFailed"))start.set((Integer)a[0]);return null;});
   startAttempted=true;call(tm,"startTethering",new Class<?>[]{reqType,Executor.class,sc},req,INLINE,startCb);
   if(!waitFor(()->start.get()!=-1,12000)||start.get()!=0)throw new IllegalStateException("Start status "+start.get());
   final Object mt=tm;final String dt=down;final Network expected=net;
   final boolean wifiPath=wifi;
   selected=waitFor(()->expected.equals(upstream.get())&&(wifiPath?soleDownstream(mt)!=null:only(mt,dt)),12000);
   android.util.Log.i("IglaGatewayProbe","UPSTREAM_SELECTION_RESULT selected="+selected+" expected="+net+" actual="+upstream.get()+" downstream="+soleDownstream(tm));
   if(!selected)throw new IllegalStateException("Expected "+net+" actual "+upstream.get());
   if(wifi){
    stage="external_wifi_udp";down=soleDownstream(tm);
    byte[] rx=new byte[4096];StructPollfd poll=new StructPollfd();poll.fd=tun.getFileDescriptor();poll.events=(short)OsConstants.POLLIN;
    long deadline=SystemClock.elapsedRealtime()+65000;
    do{
     if(leaseLost.get()||!net.equals(leased.get())||!net.equals(upstream.get())||!only(tm,down))throw new IllegalStateException("Wi-Fi upstream changed or lease lost");
     if(Os.poll(new StructPollfd[]{poll},250)>0&&(poll.revents&OsConstants.POLLIN)!=0){int count=Os.read(tun.getFileDescriptor(),rx,0,rx.length);if(clients.get()>0&&GatewayFixturePacket.matches(rx,count)){externalUdp=true;android.util.Log.i("IglaGatewayProbe","UPSTREAM_EXTERNAL_UDP_RECEIVED bytes="+count+" clients="+clients.get());break;}}
    }while(SystemClock.elapsedRealtime()<deadline);
    selectionStable=!leaseLost.get()&&net.equals(leased.get())&&net.equals(upstream.get())&&only(tm,down);
    android.util.Log.i("IglaGatewayProbe","UPSTREAM_STABILITY stable="+selectionStable+" clientUdp="+externalUdp+" clients="+clients.get());
    if(!externalUdp)throw new IllegalStateException("No matching Wi-Fi client UDP; connected="+clients.get());
   }else{
   stage="synthetic_udp";
   NetworkInterface nif=NetworkInterface.getByName(down);byte[] routerMac=nif.getHardwareAddress();byte[] router=null;
   for(InterfaceAddress a:nif.getInterfaceAddresses())if(a.getAddress() instanceof Inet4Address&&a.getNetworkPrefixLength()==24){router=a.getAddress().getAddress();break;}
   if(router==null||routerMac==null||routerMac.length!=6)throw new IllegalStateException("Missing test TAP IPv4 / MAC");
   byte[] client=router.clone();client[3]=(byte)((router[3]&255)==2?3:2);
   byte[] packet=GatewayFixturePacket.udp(routerMac,client);
   byte[] rx=new byte[4096];StructPollfd poll=new StructPollfd();poll.fd=tun.getFileDescriptor();poll.events=(short)OsConstants.POLLIN;
   long until=SystemClock.elapsedRealtime()+5000;
   do{
    if(leaseLost.get()||!net.equals(leased.get())||!net.equals(upstream.get())||!only(tm,down))throw new IllegalStateException("Upstream changed during fixture");
    Os.write(tap.getFileDescriptor(),packet,0,packet.length);
    if(Os.poll(new StructPollfd[]{poll},300)>0&&(poll.revents&OsConstants.POLLIN)!=0){
     int count=Os.read(tun.getFileDescriptor(),rx,0,rx.length);
     if(GatewayFixturePacket.matches(rx,count)){udp=true;break;}
    }
   }while(SystemClock.elapsedRealtime()<until);
   selectionStable=!leaseLost.get()&&net.equals(leased.get())&&net.equals(upstream.get())&&only(tm,down);
   if(!udp)throw new IllegalStateException("No matching synthetic UDP on test TUN");
   }
  }catch(Exception e){error=stage+":"+err(e);}
  finally{
   final Object mt=tm;
   if(startAttempted)try{call(tm,"stopTethering",new Class<?>[]{int.class},tetherType);stopped=waitFor(()->only(mt,null)&&upstream.get()==null,10000);}catch(Exception e){error+=";stop:"+err(e);}
   else stopped=tm!=null&&only(tm,null);
   if(apChanged&&wifiManager!=null&&previousAp!=null)try{
    apRestored=stopped&&Boolean.TRUE.equals(call(wifiManager,"setSoftApConfiguration",new Class<?>[]{apType},previousAp));
    if(apRestored)apRestored=previousAp.equals(call(wifiManager,"getSoftApConfiguration",new Class<?>[0]));
    if(!apRestored)error+=";apRestore:unverified";
   }catch(Exception e){error+=";apRestore:"+err(e);}
   if(resetNeeded)try{call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},false);reset=true;}catch(Exception e){error+=";reset:"+err(e);}
   if(event!=null)try{call(tm,"unregisterTetheringEventCallback",new Class<?>[]{eventType},event);}catch(Exception e){error+=";callback:"+err(e);}
   if(request!=null)try{call(request,"release",new Class<?>[0]);}catch(Exception e){error+=";release:"+err(e);}
   if(tap!=null)try{tap.close();final String dt=down;tapRemoved=waitFor(()->gone(dt),2500);}catch(Exception e){error+=";tap:"+err(e);}
   if(includeNeeded)try{call(em,"setIncludeTestInterfaces",new Class<?>[]{boolean.class},false);}catch(Exception e){error+=";include:"+err(e);}
   if(leaseRequested&&lease!=null&&leaseManager!=null)try{leaseManager.unregisterNetworkCallback(lease);leaseReleased=true;}catch(Exception e){error+=";leaseRelease:"+err(e);}
   if(net!=null)try{call(tnm,"teardownTestNetwork",new Class<?>[]{Network.class},net);final ConnectivityManager c=cm;final String ut=up;netGone=waitFor(()->find(c,ut)==null,2500);}catch(Exception e){error+=";teardown:"+err(e);}
   if(tun!=null)try{tun.close();final String ut=up;tunRemoved=waitFor(()->gone(ut),2500);}catch(Exception e){error+=";tun:"+err(e);}
   java.lang.ref.Reference.reachabilityFence(lifetime);
  }
  boolean pass=selected&&leaseHeld&&leaseReleased&&selectionStable&&(wifi?externalUdp&&apRestored:udp&&tapRemoved)&&stopped&&reset&&tunRemoved&&netGone&&error.isEmpty();
  return (pass?(wifi?"PASS_UPSTREAM_CLIENT_UDP":"PASS_UPSTREAM_UDP_FIXTURE"):"FAIL_UPSTREAM_UDP_FIXTURE")+" | path="+(wifi?"wifi":"ethernet")+" | selected="+selected+" | syntheticUdp="+udp+" | externalUdp="+externalUdp+" | clients="+clients.get()+" | tetherStopped="+stopped+" | preferenceReset="+reset+" | tapRemoved="+tapRemoved+" | tunRemoved="+tunRemoved+" | networkGone="+netGone+" | leaseHeld="+leaseHeld+" | leaseReleased="+leaseReleased+" | selectionStable="+selectionStable+" | apRestored="+apRestored+" | vpnForwarding=false | externalClient="+externalUdp+(error.isEmpty()?"":" | error="+error);
 }
 private GatewayUpstreamExperiment(){}
}
