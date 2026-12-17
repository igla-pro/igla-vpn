package pro.igla.vpn;
import android.content.Context;
import android.net.*;
import android.net.wifi.WifiManager;
import android.os.*;
import java.net.*;
import java.lang.reflect.*;
import java.util.Collection;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
/** Explicit diagnostic, one isolated external client. Never production admission.
 * Android fallback can occur. Client namespace isolation must be configured first. */
final class GatewayExternalUpstream {
 private final AtomicBoolean cancelled=new AtomicBoolean(),lost=new AtomicBoolean(),seen=new AtomicBoolean(),fallback=new AtomicBoolean(),clientViolation=new AtomicBoolean();
 private final AtomicReference<Network> leased=new AtomicReference<>(),upstream=new AtomicReference<>();
 private final AtomicInteger clients=new AtomicInteger(-1),events=new AtomicInteger();
 private final CountDownLatch ready=new CountDownLatch(1),finished=new CountDownLatch(1);
 private final AtomicReference<Boolean> complete=new AtomicReference<>();
 private volatile ConnectivityManager cm;private volatile Network physical,net;
 private volatile Object tm,tnm;private volatile ParcelFileDescriptor fd;
 private volatile String iface,directEgress="unknown";private volatile boolean selected,window,started,loaned,manual;
 private WifiManager wifi;
 private static Object call(Object o,String m,Class<?>[] p,Object... a)throws Exception{return o.getClass().getMethod(m,p).invoke(o,a);}
 private static String[] ifaces(Object tm)throws Exception{return (String[])call(tm,"getTetheredIfaces",new Class<?>[0]);}
 private boolean oneAp()throws Exception{String[] a=ifaces(tm);return a!=null&&a.length==1&&"ap0".equals(a[0]);}
 private boolean stopped(){try{String[] a=ifaces(tm);return a!=null&&a.length==0;}catch(Exception e){return false;}}
 private Network find(){if(cm==null||iface==null)return null;for(Network n:cm.getAllNetworks()){LinkProperties p=cm.getLinkProperties(n);if(p!=null&&iface.equals(p.getInterfaceName()))return n;}return null;}
 private static boolean waitFor(java.util.function.BooleanSupplier predicate,long ms){long end=SystemClock.elapsedRealtime()+ms;do{if(predicate.getAsBoolean())return true;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);return false;}
 private void baseline(boolean ap)throws Exception{
  if(cancelled.get())throw new IllegalStateException("CANCELLED");
  if(physical==null||!physical.equals(cm.getActiveNetwork()))throw new IllegalStateException("MOBILE_CHANGED");
  NetworkCapabilities c=cm.getNetworkCapabilities(physical);
  if(c==null||!c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))throw new IllegalStateException("VALIDATED_CELLULAR_REQUIRED");
  if(wifi.getWifiState()!=WifiManager.WIFI_STATE_DISABLED||!"0".equals(GatewaySystemDiagnostics.bluetoothSetting())||!"0".equals(GatewaySystemDiagnostics.airplaneSetting()))throw new IllegalStateException("STA_BT_AIRPLANE_STATE");
  for(Network n:cm.getAllNetworks()){
   if(n.equals(physical))continue;
   NetworkCapabilities nc=cm.getNetworkCapabilities(n);LinkProperties lp=cm.getLinkProperties(n);
   if(nc==null||lp==null)throw new IllegalStateException("UNKNOWN_NETWORK");
   if(iface!=null&&iface.equals(lp.getInterfaceName())&&nc.hasTransport(7)&&!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))continue;
   if(ap&&GatewayOfflineInventory.localAp(nc,lp,true,false))continue;
   throw new IllegalStateException("OTHER_NETWORK_PRESENT");
  }
 }
 private boolean clientCountOk(){int n=clients.get();return manual?n>=0&&n<=1:n==1;}
 private void guard()throws Exception{
  baseline(true);
  if(!window||!selected||fallback.get()||clientViolation.get()||lost.get()||net==null||!net.equals(leased.get())||!net.equals(find())||!net.equals(upstream.get())||!oneAp()||!clientCountOk())throw new IllegalStateException("UPSTREAM_OR_CLIENT_CHANGED");
 }
 ParcelFileDescriptor awaitLoan()throws Exception{
  if(!ready.await(45000,TimeUnit.MILLISECONDS))throw new IllegalStateException("CORE_READY_TIMEOUT");
  synchronized(this){guard();if(loaned||fd==null)throw new IllegalStateException("NO_CORE_FD");ParcelFileDescriptor copy=ParcelFileDescriptor.dup(fd.getFileDescriptor());loaned=true;return copy;}
 }
 String coreProbe()throws Exception{
  guard();String ip;
  try{ip=manual?GatewayOnlineProbe.egressV4Bounded(net,12000):GatewayOnlineProbe.egressV4(net);}
  catch(Exception e){if(!manual)throw e;guard();return "FAIL_EXTERNAL_CORE_PROBE | direct="+directEgress+" | error="+GatewayExternalPolicy.safeFailure(e);}
  guard();return "EXTERNAL_CORE_EGRESS | ip="+ip+" | direct="+directEgress;
 }
 String observe(){try{guard();return "EXTERNAL_GUARD_OK";}catch(Exception e){return "EXTERNAL_GUARD_FAIL | reason="+GatewayExternalPolicy.safeFailure(e);}}
 void complete(boolean ok){if(ok&&(!window||!loaned))throw new IllegalStateException("NO_ACTIVE_CORE");if(!complete.compareAndSet(null,ok))throw new IllegalStateException("DUPLICATE_COMPLETION");}
 void requestCancel(){cancelled.set(true);}
 void cancelAndWait(){requestCancel();if(started)try{finished.await(18000,TimeUnit.MILLISECONDS);}catch(InterruptedException e){Thread.currentThread().interrupt();}}
 String run(Context context){return run(context,false);}
 String run(Context context,boolean manualMode){
  synchronized(this){if(started||cancelled.get())return "FAIL_EXTERNAL_SESSION";manual=manualMode;started=true;}
  try{return execute(context);}finally{window=false;ready.countDown();finished.countDown();}
 }
 private String execute(Context context){
  if(context==null||!GatewayCoreQaPolicy.deviceAllowed()||!GatewayOfflinePolicy.enabled()||android.os.Process.myUid()!=2000)return "FAIL_EXTERNAL_POLICY";
  for(String p:new String[]{"MANAGE_TEST_NETWORKS","NETWORK_SETTINGS","TETHER_PRIVILEGED"})if(context.checkSelfPermission("android.permission."+p)!=0)return "FAIL_EXTERNAL_PERMISSION";
  String stage="shell_context",error="",direct="unknown",physicalAfter="unknown";boolean armed=false,mutated=false,reset=false,apStopped=false,leaseRequested=false,leaseReleased=true,networkGone=true,fdClosed=true,ifaceGone=true,callbackClosed=true,stable=false,physicalStable=false;
  Object evt=null;Class<?> evtType=null;ConnectivityManager.NetworkCallback lease=null;Binder lifetime=new Binder();
  try{
   Context shell=GatewayUpstreamExperiment.shellContext(context);
   cm=shell.getSystemService(ConnectivityManager.class);tm=shell.getSystemService("tethering");tnm=context.getSystemService("test_network");
   try{wifi=shell.getSystemService(WifiManager.class);}catch(RuntimeException ignored){}if(wifi==null)wifi=context.getSystemService(WifiManager.class);
   if(cm==null||tm==null||tnm==null||wifi==null)throw new IllegalStateException("REQUIRED_SERVICE");
   stage="baseline";armed=oneAp();if(!armed)throw new IllegalStateException("EXACTLY_AP0_REQUIRED");physical=cm.getActiveNetwork();baseline(true);
   stage="callback";evtType=Class.forName("android.net.TetheringManager$TetheringEventCallback");
   evt=java.lang.reflect.Proxy.newProxyInstance(evtType.getClassLoader(),new Class<?>[]{evtType},(p,m,a)->{
    switch(m.getName()){
     case "hashCode":return System.identityHashCode(p);
     case "equals":return p==a[0];
     case "toString":return "igla-external-diagnostic";
     case "onUpstreamChanged":Network u=(Network)a[0];upstream.set(u);seen.set(true);events.incrementAndGet();if(selected&&!java.util.Objects.equals(net,u)&&(window||u!=null))fallback.set(true);return null;
     case "onClientsChanged":if(a!=null&&a.length==1&&a[0] instanceof Collection){int count=((Collection<?>)a[0]).size();clients.set(count);if(window&&(!manual&&count!=1||manual&&count>1))clientViolation.set(true);}return null;
     default:return null;
    }
   });
   callbackClosed=false;call(tm,"registerTetheringEventCallback",new Class<?>[]{Executor.class,evtType},(Executor)Runnable::run,evt);
   if(!waitFor(()->seen.get()&&clients.get()>=0,4000)||!clientCountOk())throw new IllegalStateException(manual?"AT_MOST_ONE_CLIENT_REQUIRED":"ONE_ISOLATED_CLIENT_REQUIRED");
   if(upstream.get()!=null&&!physical.equals(upstream.get()))throw new IllegalStateException("UNEXPECTED_BASELINE_UPSTREAM");
   stage="direct_baseline";direct=GatewayOnlineProbe.egressV4(physical);directEgress=direct;if(!GatewayExternalPolicy.publicV4(direct))throw new IllegalStateException("INVALID_DIRECT_EGRESS");baseline(true);
   stage="create_tun";LinkAddress addr=LinkAddress.class.getConstructor(String.class).newInstance("192.0.2.2/24");Object t;
   try{t=call(tnm,"createTunInterface",new Class<?>[]{LinkAddress[].class},(Object)new LinkAddress[]{addr});}
   catch(NoSuchMethodException e){t=call(tnm,"createTunInterface",new Class<?>[]{java.util.Collection.class},java.util.Collections.singletonList(addr));}
   fd=(ParcelFileDescriptor)call(t,"getFileDescriptor",new Class<?>[0]);fdClosed=false;iface=(String)call(t,"getInterfaceName",new Class<?>[0]);ifaceGone=false;
   if(fd==null||!fd.getFileDescriptor().valid()||!GatewayTunPolicy.testInterface(iface))throw new IllegalStateException("INVALID_TUN");
   LinkProperties lp=new LinkProperties();lp.setInterfaceName(iface);call(lp,"addLinkAddress",new Class<?>[]{LinkAddress.class},addr);if(manual)lp.setDnsServers(java.util.Collections.singletonList(InetAddress.getByName(GatewayOnlineConfig.V4)));
   Class<?> route=Class.forName("android.net.RouteInfo"),prefix=Class.forName("android.net.IpPrefix");
   Object dst=prefix.getConstructor(String.class).newInstance("0.0.0.0/0");
   call(lp,"addRoute",new Class<?>[]{route},route.getConstructor(prefix,InetAddress.class,String.class).newInstance(dst,InetAddress.getByName("192.0.2.1"),iface));
   stage="lease";NetworkSpecifier spec=(NetworkSpecifier)Class.forName("android.net.TestNetworkSpecifier").getConstructor(String.class).newInstance(iface);
   NetworkRequest request=new NetworkRequest.Builder().clearCapabilities().addTransportType(7).setNetworkSpecifier(spec).build();
   lease=new ConnectivityManager.NetworkCallback(){@Override public void onAvailable(Network n){leased.set(n);}@Override public void onLost(Network n){if(n.equals(leased.get()))lost.set(true);}};
   leaseRequested=true;leaseReleased=false;cm.requestNetwork(request,lease);
   stage="register";networkGone=false;call(tnm,"setupTestNetwork",new Class<?>[]{LinkProperties.class,boolean.class,IBinder.class},lp,true,lifetime);
   if(!waitFor(()->find()!=null,4000))throw new IllegalStateException("TEST_NETWORK_NOT_FOUND");net=find();
   if(!waitFor(()->net.equals(leased.get())&&!lost.get(),4000))throw new IllegalStateException("LEASE_UNAVAILABLE");
   stage="selection";baseline(true);if(!oneAp()||!clientCountOk())throw new IllegalStateException("CLIENT_CHANGED");
   mutated=true;call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},true);
   long until=SystemClock.elapsedRealtime()+10000;
   while(SystemClock.elapsedRealtime()<until){
    baseline(true);if(lost.get()||!net.equals(leased.get())||!oneAp()||!clientCountOk())throw new IllegalStateException("SELECTION_GUARD");
    Network u=upstream.get();if(net.equals(u)){selected=true;break;}if(u!=null&&!physical.equals(u))throw new IllegalStateException("FOREIGN_UPSTREAM");SystemClock.sleep(50);
   }
   if(!selected)throw new IllegalStateException("TEST_UPSTREAM_NOT_SELECTED");
   stage="external_client";window=true;guard();ready.countDown();
   long deadline=SystemClock.elapsedRealtime()+280000;
   while(SystemClock.elapsedRealtime()<deadline){guard();Boolean ok=complete.get();if(ok!=null){stable=ok;break;}SystemClock.sleep(80);}
   guard();if(!stable)throw new IllegalStateException("EXTERNAL_CORE_OR_CLIENT_FAILED");
  }catch(Exception e){Throwable x=e instanceof InvocationTargetException&&e.getCause()!=null?e.getCause():e;String m=x.getMessage();error=stage+":"+x.getClass().getSimpleName()+(m!=null&&m.matches("[A-Z0-9_]{1,100}")?":"+m:"");}
  finally{
   window=false;ready.countDown();
   // Never remove the TEST network first. Even this ordering is not atomic protection.
   if(armed&&tm!=null){try{call(tm,"stopTethering",new Class<?>[]{int.class},0);apStopped=waitFor(this::stopped,8000);}catch(Exception e){error+=";ap_stop:"+e.getClass().getSimpleName();}}
   if(mutated&&tm!=null){try{call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},false);reset=true;}catch(Exception e){error+=";reset:"+e.getClass().getSimpleName();}}
   if(evt!=null&&tm!=null)try{call(tm,"unregisterTetheringEventCallback",new Class<?>[]{evtType},evt);callbackClosed=true;}catch(Exception e){error+=";callback:"+e.getClass().getSimpleName();}
   if(leaseRequested&&lease!=null&&cm!=null)try{cm.unregisterNetworkCallback(lease);leaseReleased=true;}catch(Exception e){error+=";lease:"+e.getClass().getSimpleName();}
   if(!networkGone&&tnm!=null)try{Network n=net==null?find():net;if(n!=null)call(tnm,"teardownTestNetwork",new Class<?>[]{Network.class},n);networkGone=waitFor(()->find()==null,2500);}catch(Exception e){error+=";teardown:"+e.getClass().getSimpleName();}
   if(fd!=null)try{fd.close();fdClosed=true;ifaceGone=waitFor(()->{try{return java.net.NetworkInterface.getByName(iface)==null;}catch(Exception e){return false;}},2500);}catch(Exception e){error+=";fd:"+e.getClass().getSimpleName();}
   java.lang.ref.Reference.reachabilityFence(lifetime);
   try{if(cm!=null&&physical!=null&&physical.equals(cm.getActiveNetwork())){NetworkCapabilities c=cm.getNetworkCapabilities(physical);physicalStable=c!=null&&c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);if(physicalStable)physicalAfter=GatewayOnlineProbe.egressV4(physical);}}catch(Exception ignored){}
  }
  boolean cleaned=(!armed||apStopped)&&(!mutated||reset)&&leaseReleased&&networkGone&&fdClosed&&ifaceGone&&callbackClosed;
  boolean pass=GatewayExternalPolicy.pass(selected,stable&&!fallback.get()&&!clientViolation.get(),Boolean.TRUE.equals(complete.get()),apStopped,cleaned,physicalStable)&&error.isEmpty();
  return (pass?(manual?"MANUAL_SESSION_CLOSED":"PASS_EXTERNAL_SESSION"):manual?"FAIL_MANUAL_SESSION":"FAIL_EXTERNAL_SESSION")+" | manual="+manual+" | selected="+selected+" | selectionStable="+(selected&&!fallback.get()&&!lost.get()&&!clientViolation.get()&&(stable||"external_client:IllegalStateException:EXTERNAL_CORE_OR_CLIENT_FAILED".equals(error)))+" | coreCompleted="+Boolean.TRUE.equals(complete.get())+" | fallbackObserved="+fallback.get()+" | clientViolationObserved="+clientViolation.get()+" | upstreamEvents="+events.get()+" | directEgress="+direct+" | directEgressAfter="+physicalAfter+" | physicalStable="+physicalStable+" | tetherStopped="+apStopped+" | preferenceMutationAttempted="+mutated+" | preferenceResetAck="+reset+" | preferenceRestoreVerified=false | cleanupComplete="+cleaned+" | leaseReleased="+leaseReleased+" | networkGone="+networkGone+" | fdClosed="+fdClosed+" | ifaceGone="+ifaceGone+" | callbackClosed="+callbackClosed+" | error="+error+" | independentFilterInstalled=false | gatewayEnabled=false | productionKillSwitch=false";
 }
}
