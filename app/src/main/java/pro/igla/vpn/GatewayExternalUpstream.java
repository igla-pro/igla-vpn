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
 private volatile String directProvider="unknown";private volatile String iface,directEgress="unknown",baselineError="none",startupFailure="none";private volatile int baselineAttempts;private volatile boolean selected,window,started,loaned,manual,persistent;private volatile int tetherType=0;private boolean combined;private int ownerUid=-1;private volatile String downstream;private volatile long heartbeat;private String[] downstreamRegex;
 private final AtomicReference<String> rejectedNetwork=new AtomicReference<>("");
 private volatile IBinder ownerCheck;private Network attachedVpn,attachedPhysical;
 private final AtomicBoolean ownerVerifiedByApp=new AtomicBoolean();
 private boolean verifyAppOwner(Network n,String name){
  IBinder check=ownerCheck;if(check==null||!check.isBinderAlive())return false;
  Parcel in=Parcel.obtain(),out=Parcel.obtain();
  try{in.writeInterfaceToken(GatewayCombinedPolicy.OWNER_CHECK_DESCRIPTOR);n.writeToParcel(in,0);in.writeString(name);
   if(!check.transact(GatewayCombinedPolicy.OWNER_CHECK,in,out,0))return false;
   out.readException();boolean verified=out.readInt()==1&&out.dataAvail()==0;
   if(verified&&ownerVerifiedByApp.compareAndSet(false,true))GatewayDiagnostics.note("own phone VPN verified by app UID");
   return verified;
  }catch(Exception e){GatewayDiagnostics.failure("app owner check",e);return false;}
  finally{in.recycle();out.recycle();}
 }
 private WifiManager wifi;
 private static Object call(Object o,String m,Class<?>[] p,Object... a)throws Exception{return o.getClass().getMethod(m,p).invoke(o,a);}
 private static String[] ifaces(Object tm)throws Exception{return (String[])call(tm,"getTetheredIfaces",new Class<?>[0]);}
 private boolean oneAp()throws Exception{
  String[] a=ifaces(tm);
  if(!persistent)return a!=null&&a.length==1&&"ap0".equals(a[0]);
  if(a==null||a.length!=1||!GatewaySharingPolicy.matches(a[0],downstreamRegex))return false;
  if(downstream==null)downstream=a[0];return downstream.equals(a[0]);
 }
 private void startTether()throws Exception{
  Class<?> request=Class.forName("android.net.TetheringManager$TetheringRequest"),builder=Class.forName("android.net.TetheringManager$TetheringRequest$Builder"),cb=Class.forName("android.net.TetheringManager$StartTetheringCallback");
  Object b=builder.getConstructor(int.class).newInstance(tetherType);
  call(b,"setShouldShowEntitlementUi",new Class<?>[]{boolean.class},false);
  Object r=call(b,"build",new Class<?>[0]);AtomicInteger result=new AtomicInteger(-1);
  Object callback=java.lang.reflect.Proxy.newProxyInstance(cb.getClassLoader(),new Class<?>[]{cb},(p,m,a)->{
   switch(m.getName()){case "hashCode":return System.identityHashCode(p);case "equals":return p==a[0];case "toString":return "igla-sharing-start";case "onTetheringStarted":result.set(0);return null;case "onTetheringFailed":result.set((Integer)a[0]);return null;default:return null;}
  });
  call(tm,"startTethering",new Class<?>[]{request,Executor.class,cb},r,(Executor)Runnable::run,callback);
  if(!waitFor(()->cancelled.get()||result.get()>=0,15000)||cancelled.get()||result.get()!=0)throw new IllegalStateException("TETHER_START_"+result.get());
  if(!waitFor(()->{try{return cancelled.get()||oneAp();}catch(Exception e){return false;}},20000)||cancelled.get()||!oneAp())throw new IllegalStateException("DOWNSTREAM_NOT_READY");
 }
 private static long counter(String iface,String name){
  if(!GatewayTunPolicy.testInterface(iface))return -1;
  try(java.io.BufferedReader r=new java.io.BufferedReader(new java.io.FileReader("/sys/class/net/"+iface+"/statistics/"+name))){
   long n=Long.parseLong(r.readLine());return n>=0?n:-1;
  }catch(Exception e){return -1;}
 }
 private String stats(){return " | clients="+clients.get()+" | downstream="+downstream+" | uploadBytes="+counter(iface,"tx_bytes")+" | downloadBytes="+counter(iface,"rx_bytes");}
 static String recover(Context context,int type){
  if(!GatewayOfflinePolicy.enabled()||android.os.Process.myUid()!=2000||!GatewaySharingPolicy.validType(type))return "FAIL_SHARING_RECOVERY | error=POLICY";
  try{
   Context shell=GatewayUpstreamExperiment.shellContext(context);Object tm=shell.getSystemService("tethering");ConnectivityManager cm=shell.getSystemService(ConnectivityManager.class);
   if(tm==null||cm==null)throw new IllegalStateException("REQUIRED_SERVICE");
   String[] active=ifaces(tm),regex=(String[])call(tm,type==0?"getTetherableWifiRegexs":"getTetherableUsbRegexs",new Class<?>[0]);
   if(active==null||active.length>1||(active.length==1&&!GatewaySharingPolicy.matches(active[0],regex)))throw new SecurityException("FOREIGN_DOWNSTREAM");
   if(active.length==1)call(tm,"stopTethering",new Class<?>[]{int.class},type);
   boolean stopped=waitFor(()->{try{String[] a=ifaces(tm);return a!=null&&a.length==0;}catch(Exception e){return false;}},10000);
   if(!stopped)throw new IllegalStateException("DOWNSTREAM_STOP_UNVERIFIED");
   boolean gone=waitFor(()->{for(Network n:cm.getAllNetworks()){LinkProperties lp=cm.getLinkProperties(n);if(lp!=null&&GatewayTunPolicy.testInterface(lp.getInterfaceName()))return false;}return true;},15000);
   if(!gone)throw new IllegalStateException("TEST_NETWORK_STILL_PRESENT");
   call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},false);
   return "PASS_SHARING_RECOVERY | cleanupComplete=true | tetherStopped=true | preferenceMutationAttempted=true | preferenceResetAck=true | preferenceRestoreVerified=false | networkGone=true";
  }catch(Exception e){return "FAIL_SHARING_RECOVERY | error="+GatewayExternalPolicy.safeFailure(e);}
 }
 private boolean stopped(){try{String[] a=ifaces(tm);return a!=null&&a.length==0;}catch(Exception e){return false;}}
 private Network find(){if(cm==null||iface==null)return null;for(Network n:cm.getAllNetworks()){LinkProperties p=cm.getLinkProperties(n);if(p!=null&&iface.equals(p.getInterfaceName()))return n;}return null;}
 private static boolean waitFor(java.util.function.BooleanSupplier predicate,long ms){long end=SystemClock.elapsedRealtime()+ms;do{if(predicate.getAsBoolean())return true;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<end);return false;}
 private void baseline(boolean ap)throws Exception{
  if(cancelled.get())throw new IllegalStateException("CANCELLED");
  Network defaultNet=cm.getActiveNetwork();
  if(physical==null||(!physical.equals(defaultNet)&&!(attachedVpn!=null&&attachedVpn.equals(defaultNet))))throw new IllegalStateException("MOBILE_CHANGED");
  NetworkCapabilities c=cm.getNetworkCapabilities(physical);
  if(c==null||!c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))throw new IllegalStateException("VALIDATED_CELLULAR_REQUIRED");
  if(wifi.getWifiState()!=WifiManager.WIFI_STATE_DISABLED||!"0".equals(GatewaySystemDiagnostics.bluetoothSetting())||!"0".equals(GatewaySystemDiagnostics.airplaneSetting()))throw new IllegalStateException("STA_BT_AIRPLANE_STATE");
  for(Network n:cm.getAllNetworks()){
   if(n.equals(physical))continue;
   NetworkCapabilities nc=cm.getNetworkCapabilities(n);LinkProperties lp=cm.getLinkProperties(n);
   if(nc==null||lp==null){rejectedNetwork.compareAndSet(""," | rejectedNet="+n+" | rejectedReason=UNKNOWN_NETWORK | capabilitiesPresent="+(nc!=null)+" | linkPropertiesPresent="+(lp!=null));throw new IllegalStateException("UNKNOWN_NETWORK");}
   if(iface!=null&&iface.equals(lp.getInterfaceName())&&nc.hasTransport(7)&&!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))continue;
   if(ap&&(persistent?GatewaySharingPolicy.localDownstream(downstream,nc,lp):GatewayOfflineInventory.localAp(nc,lp,true,false)))continue;
   if(attachedVpn!=null&&n.equals(attachedVpn)&&nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&!nc.hasTransport(7)&&(nc.getOwnerUid()==-1||nc.getOwnerUid()==ownerUid)&&GatewayAttachedSession.normalAddress(lp)&&verifyAppOwner(n,lp.getInterfaceName()))continue;
   if(attachedVpn==null&&persistent&&GatewayCombinedPolicy.ownVpn(combined,nc,lp,ownerUid))continue;
   boolean phoneAddress=lp.getLinkAddresses().stream().anyMatch(a->a.getPrefixLength()==30&&GatewayCombinedPolicy.PHONE4.equals(a.getAddress().getHostAddress()));
   boolean candidate=GatewayCombinedPolicy.needsOwnerProof(attachedVpn==null&&persistent&&combined,nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN),nc.hasTransport(7),nc.getOwnerUid(),ownerUid,phoneAddress);
   if(candidate&&GatewayCombinedPolicy.ownerProofAccepted(candidate,verifyAppOwner(n,lp.getInterfaceName())))continue;
   String detail=GatewayCombinedPolicy.rejectedNetwork(n.toString(),lp.getInterfaceName(),combined,nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN),nc.hasTransport(7),nc.getOwnerUid(),ownerUid,lp.getLinkAddresses().stream().anyMatch(a->a.getPrefixLength()==30&&GatewayCombinedPolicy.PHONE4.equals(a.getAddress().getHostAddress())),nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN));
   if(candidate)detail+=" | ownerProof=APP_REJECTED_OR_UNAVAILABLE";
   rejectedNetwork.compareAndSet("",detail);
   GatewayDiagnostics.note("foreign network"+detail);
   throw new IllegalStateException("OTHER_NETWORK_PRESENT");
  }
 }
 private boolean clientCountOk(){int n=clients.get();return persistent?(tetherType==1||n>=0):manual?n>=0&&n<=1:n==1;}
 private void guard()throws Exception{
  baseline(true);
  if(!window||!selected||fallback.get()||clientViolation.get()||lost.get()||net==null||!net.equals(leased.get())||!net.equals(find())||!net.equals(upstream.get())||!oneAp()||!clientCountOk())throw new IllegalStateException("UPSTREAM_OR_CLIENT_CHANGED");
 }
 ParcelFileDescriptor awaitLoan()throws Exception{
  if(!ready.await(120000,TimeUnit.MILLISECONDS))throw new IllegalStateException("CORE_READY_TIMEOUT");
  if(!"none".equals(startupFailure))throw new IllegalStateException("UPSTREAM_START_FAILED:"+startupFailure);
  synchronized(this){guard();if(loaned||fd==null)throw new IllegalStateException("NO_CORE_FD");ParcelFileDescriptor copy=ParcelFileDescriptor.dup(fd.getFileDescriptor());loaned=true;return copy;}
 }
 private String probeDirect()throws Exception{
  for(int i=0;i<2;i++){
   baseline(true);baselineAttempts++;
   try{GatewayOnlineProbe.SharingEgress p=GatewayOnlineProbe.sharingEgress(physical,10000,"physical",null);String ip=p.ip;directProvider=p.provider;if(!GatewayExternalPolicy.publicV4(ip))throw new IllegalStateException("INVALID_DIRECT_EGRESS");baselineError="none";return ip;}
   catch(Exception e){baselineError=GatewayExternalPolicy.safeFailure(e);GatewayDiagnostics.failure("physical baseline",e);}
   baseline(true);if(i==0)SystemClock.sleep(400);
  }
  return "unknown";
 }
 String coreProbe()throws Exception{
  guard();String ip;
  if(persistent&&!GatewayExternalPolicy.publicV4(directEgress)){
   baselineAttempts++;try{GatewayOnlineProbe.SharingEgress p=GatewayOnlineProbe.sharingEgress(physical,10000,"physical",null);String d=p.ip;if(GatewayExternalPolicy.publicV4(d)){directEgress=d;directProvider=p.provider;baselineError="none";}else baselineError="INVALID_DIRECT_EGRESS";}catch(Exception e){baselineError=GatewayExternalPolicy.safeFailure(e);GatewayDiagnostics.failure("physical baseline retry",e);}guard();
  }
  String tunnelProvider="cloudflare";
  try{
   if(persistent){
    GatewayOnlineProbe.SharingEgress p=GatewayOnlineProbe.sharingEgress(net,12000,"gateway",null);ip=p.ip;tunnelProvider=p.provider;
    if(!GatewayExternalPolicy.pairedProviders(directProvider,tunnelProvider)){
     guard();baselineAttempts++;
     GatewayOnlineProbe.SharingEgress d=GatewayOnlineProbe.sharingEgress(physical,10000,"physical paired",tunnelProvider);
     directEgress=d.ip;directProvider=d.provider;baselineError="none";
    }
    if(!GatewayExternalPolicy.pairedProviders(directProvider,tunnelProvider))throw new IllegalStateException("EGRESS_PROVIDER_MISMATCH");
   }else ip=manual?GatewayOnlineProbe.egressV4Bounded(net,12000):GatewayOnlineProbe.egressV4(net);
  }
  catch(Exception e){GatewayDiagnostics.failure("gateway core probe",e);if(!manual)throw e;guard();return "FAIL_EXTERNAL_CORE_PROBE | direct="+directEgress+" | error="+GatewayExternalPolicy.safeFailure(e);}
  guard();return "EXTERNAL_CORE_EGRESS | ip="+ip+" | direct="+directEgress+(persistent?" | directProvider="+directProvider+" | tunnelProvider="+tunnelProvider:"");
 }
 String observe(){try{guard();if(persistent){heartbeat=SystemClock.elapsedRealtime();return "EXTERNAL_GUARD_OK"+stats();}return "EXTERNAL_GUARD_OK";}catch(Exception e){GatewayDiagnostics.failure("external guard",e);return "EXTERNAL_GUARD_FAIL | reason="+GatewayExternalPolicy.safeFailure(e)+rejectedNetwork.get();}}
 void complete(boolean ok){if(ok&&(!window||!loaned))throw new IllegalStateException("NO_ACTIVE_CORE");if(!complete.compareAndSet(null,ok))throw new IllegalStateException("DUPLICATE_COMPLETION");}
 String trip(){if(!persistent||!started)return "TRIP_UNAVAILABLE";cancelled.set(true);boolean off=waitFor(this::stopped,10000);return "PROTECTION_TRIP | downstreamStopped="+off+" | independentFilterInstalled=false";}
 void requestCancel(){cancelled.set(true);}
 void cancelAndWait(){requestCancel();if(started)try{finished.await(18000,TimeUnit.MILLISECONDS);}catch(InterruptedException e){Thread.currentThread().interrupt();}}
 String run(Context context){return run(context,false);}
 String run(Context context,boolean manualMode){return run(context,manualMode,-1);}
 String run(Context context,boolean manualMode,int type){return run(context,manualMode,type,false);}
 String run(Context context,boolean manualMode,int type,boolean phone){return run(context,manualMode,type,phone,null);}
 String run(Context context,boolean manualMode,int type,boolean phone,IBinder check){return run(context,manualMode,type,phone,check,null,null);}
 String run(Context context,boolean manualMode,int type,boolean phone,IBinder check,Network existingVpn,Network existingPhysical){
  synchronized(this){if(started||cancelled.get())return "FAIL_EXTERNAL_SESSION";manual=manualMode;persistent=GatewaySharingPolicy.validType(type);combined=persistent&&phone;attachedVpn=existingVpn;attachedPhysical=existingPhysical;ownerCheck=combined||attachedVpn!=null?check:null;ownerUid=context==null?-1:context.getApplicationInfo().uid;tetherType=persistent?type:0;started=true;}
  try{return execute(context);}finally{ownerCheck=null;window=false;ready.countDown();finished.countDown();}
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
   stage="baseline";physical=attachedPhysical!=null?attachedPhysical:cm.getActiveNetwork();
   if(persistent){
    downstreamRegex=(String[])call(tm,tetherType==0?"getTetherableWifiRegexs":"getTetherableUsbRegexs",new Class<?>[0]);
    String[] existing=ifaces(tm);if(existing==null||existing.length>1||(existing.length==1&&!oneAp()))throw new SecurityException("FOREIGN_DOWNSTREAM");
    if(existing.length==0){baseline(false);stage="start_tether";armed=true;startTether();}
    else armed=true;
    baseline(true);
   }else{armed=oneAp();if(!armed)throw new IllegalStateException("EXACTLY_AP0_REQUIRED");baseline(true);}
   stage="callback";evtType=Class.forName("android.net.TetheringManager$TetheringEventCallback");
   evt=java.lang.reflect.Proxy.newProxyInstance(evtType.getClassLoader(),new Class<?>[]{evtType},(p,m,a)->{
    switch(m.getName()){
     case "hashCode":return System.identityHashCode(p);
     case "equals":return p==a[0];
     case "toString":return "igla-external-diagnostic";
     case "onUpstreamChanged":Network u=(Network)a[0];upstream.set(u);seen.set(true);events.incrementAndGet();if(selected&&!java.util.Objects.equals(net,u)&&(window||u!=null))fallback.set(true);return null;
     case "onClientsChanged":if(a!=null&&a.length==1&&a[0] instanceof Collection){int count=((Collection<?>)a[0]).size();clients.set(count);if(window&&!persistent&&(!manual&&count!=1||manual&&count>1))clientViolation.set(true);}return null;
     default:return null;
    }
   });
   callbackClosed=false;call(tm,"registerTetheringEventCallback",new Class<?>[]{Executor.class,evtType},(Executor)Runnable::run,evt);
   if(!waitFor(()->seen.get()&&(persistent&&tetherType==1||clients.get()>=0),4000)||!clientCountOk())throw new IllegalStateException(manual?"AT_MOST_ONE_CLIENT_REQUIRED":"ONE_ISOLATED_CLIENT_REQUIRED");
   if(upstream.get()!=null&&!physical.equals(upstream.get()))throw new IllegalStateException("UNEXPECTED_BASELINE_UPSTREAM");
   stage="direct_baseline";direct=persistent?probeDirect():GatewayOnlineProbe.egressV4(physical);directEgress=direct;if(!GatewaySharingPolicy.baselineAllowed(persistent,direct))throw new IllegalStateException("INVALID_DIRECT_EGRESS");baseline(true);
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
   stage="external_client";window=true;heartbeat=SystemClock.elapsedRealtime();guard();ready.countDown();
   long deadline=SystemClock.elapsedRealtime()+280000;
   while(persistent||SystemClock.elapsedRealtime()<deadline){guard();if(persistent&&GatewaySharingPolicy.heartbeatExpired(heartbeat,SystemClock.elapsedRealtime()))throw new IllegalStateException("APP_HEARTBEAT_LOST");Boolean ok=complete.get();if(ok!=null){stable=ok;break;}SystemClock.sleep(80);}
   guard();if(!stable)throw new IllegalStateException("EXTERNAL_CORE_OR_CLIENT_FAILED");
  }catch(Exception e){Throwable x=e instanceof InvocationTargetException&&e.getCause()!=null?e.getCause():e;String m=x.getMessage();error=stage+":"+x.getClass().getSimpleName()+(m!=null&&m.matches("[A-Z0-9_]{1,100}")?":"+m:"");if(persistent){error=stage+":"+GatewayExternalPolicy.safeFailure(x);if(!window)startupFailure=GatewayExternalPolicy.safeFailure(x);}}
  finally{
   window=false;ready.countDown();
   // Never remove the TEST network first. Even this ordering is not atomic protection.
   if(armed&&tm!=null){try{call(tm,"stopTethering",new Class<?>[]{int.class},tetherType);apStopped=waitFor(this::stopped,8000);}catch(Exception e){error+=";ap_stop:"+e.getClass().getSimpleName();}}
   if(mutated&&tm!=null){try{call(tm,"setPreferTestNetworks",new Class<?>[]{boolean.class},false);reset=true;}catch(Exception e){error+=";reset:"+e.getClass().getSimpleName();}}
   if(evt!=null&&tm!=null)try{call(tm,"unregisterTetheringEventCallback",new Class<?>[]{evtType},evt);callbackClosed=true;}catch(Exception e){error+=";callback:"+e.getClass().getSimpleName();}
   if(leaseRequested&&lease!=null&&cm!=null)try{cm.unregisterNetworkCallback(lease);leaseReleased=true;}catch(Exception e){error+=";lease:"+e.getClass().getSimpleName();}
   if(!networkGone&&tnm!=null)try{Network n=net==null?find():net;if(n!=null)call(tnm,"teardownTestNetwork",new Class<?>[]{Network.class},n);networkGone=waitFor(()->find()==null,2500);}catch(Exception e){error+=";teardown:"+e.getClass().getSimpleName();}
   if(fd!=null)try{fd.close();fdClosed=true;ifaceGone=waitFor(()->{try{return java.net.NetworkInterface.getByName(iface)==null;}catch(Exception e){return false;}},2500);}catch(Exception e){error+=";fd:"+e.getClass().getSimpleName();}
   java.lang.ref.Reference.reachabilityFence(lifetime);
   try{if(cm!=null&&physical!=null&&(physical.equals(cm.getActiveNetwork())||attachedVpn!=null&&attachedVpn.equals(cm.getActiveNetwork()))){NetworkCapabilities c=cm.getNetworkCapabilities(physical);physicalStable=c!=null&&c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);if(physicalStable)physicalAfter=GatewayOnlineProbe.egressV4(physical);}}catch(Exception ignored){}
  }
  boolean cleaned=(!armed||apStopped)&&(!mutated||reset)&&leaseReleased&&networkGone&&fdClosed&&ifaceGone&&callbackClosed;
  boolean pass=GatewayExternalPolicy.pass(selected,stable&&!fallback.get()&&!clientViolation.get(),Boolean.TRUE.equals(complete.get()),apStopped,cleaned,physicalStable)&&error.isEmpty();
  return (pass?(persistent?"SHARING_SESSION_CLOSED":manual?"MANUAL_SESSION_CLOSED":"PASS_EXTERNAL_SESSION"):persistent?"FAIL_SHARING_SESSION":manual?"FAIL_MANUAL_SESSION":"FAIL_EXTERNAL_SESSION")+" | persistent="+persistent+" | combined="+combined+" | attached="+(attachedVpn!=null)+" | manual="+manual+" | selected="+selected+" | selectionStable="+(selected&&!fallback.get()&&!lost.get()&&!clientViolation.get()&&(stable||"external_client:IllegalStateException:EXTERNAL_CORE_OR_CLIENT_FAILED".equals(error)))+" | coreCompleted="+Boolean.TRUE.equals(complete.get())+" | fallbackObserved="+fallback.get()+" | clientViolationObserved="+clientViolation.get()+" | upstreamEvents="+events.get()+" | directEgress="+directEgress+" | initialDirectEgress="+direct+" | directBaselineAttempts="+baselineAttempts+" | directBaselineError="+baselineError+" | directEgressAfter="+physicalAfter+" | physicalStable="+physicalStable+" | tetherStopped="+apStopped+" | preferenceMutationAttempted="+mutated+" | preferenceResetAck="+reset+" | preferenceRestoreVerified=false | cleanupComplete="+cleaned+" | leaseReleased="+leaseReleased+" | networkGone="+networkGone+" | fdClosed="+fdClosed+" | ifaceGone="+ifaceGone+" | callbackClosed="+callbackClosed+" | error="+error+" | ownerVerifiedByApp="+ownerVerifiedByApp.get()+rejectedNetwork.get()+" | independentFilterInstalled=false | gatewayEnabled=false | productionKillSwitch=false";
 }
}
