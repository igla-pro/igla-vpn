package pro.igla.vpn;

import android.content.Context;
import android.net.*;
import android.os.*;
import android.system.*;
import java.net.*;
import java.util.Arrays;
import java.security.SecureRandom;

/** Owned shell-side TEST-NET TUN. App observer verifies capabilities and default
 * route using its own package attribution before the fixed UDP exchange.
 * No upstream mutation, public endpoint, tethering start or VPN core. */
final class GatewayPacketProbe {
 private Object manager,tm;
 private ConnectivityManager cm;
 private Network net;
 private ParcelFileDescriptor fd;
 private String iface;
 private final Binder lifetime=new Binder();
 private boolean attempted,registered,finished,exchanged,coreLoaned,online;private Network ordinary;private int onlineStages;
 private ConnectivityManager.NetworkCallback onlineLease;private final java.util.concurrent.atomic.AtomicReference<Network> leased=new java.util.concurrent.atomic.AtomicReference<>();private final java.util.concurrent.atomic.AtomicBoolean leaseLost=new java.util.concurrent.atomic.AtomicBoolean();private boolean leaseRequested;
 private String cleanupReport,onlineV6Proof="NOT_RUN";
 private GatewayUpstreamObserver upstreamObserver;
 private static Object call(Object o,String m,Class<?>[] p,Object... a)throws Exception{return o.getClass().getMethod(m,p).invoke(o,a);}
 private Network find(){
  if(cm==null||!GatewayTunPolicy.testInterface(iface))return null;
  for(Network n:cm.getAllNetworks()){LinkProperties p=cm.getLinkProperties(n);if(p!=null&&iface.equals(p.getInterfaceName()))return n;}return null;
 }
 private void requireNoTethering()throws Exception{
  String[] active=(String[])call(tm,"getTetheredIfaces",new Class<?>[0]);
  if(active==null||active.length!=0)throw new IllegalStateException("Disable tethering");
 }
 synchronized String open(Context c){return open(c,false);}
 synchronized String openOnline(Context c){return open(c,true);}
 private synchronized String open(Context c,boolean live){
  if(finished||attempted||fd!=null)return "FAIL_PACKET_SESSION";
  if(c==null||Build.VERSION.SDK_INT!=35||android.os.Process.myUid()!=2000)return "FAIL_PACKET_PERMISSION";
  for(String p:new String[]{"MANAGE_TEST_NETWORKS","NETWORK_SETTINGS","TETHER_PRIVILEGED"})
   if(c.checkSelfPermission("android.permission."+p)!=0)return "FAIL_PACKET_PERMISSION";
  String stage="services";
  try{
   online=live;
   stage="shell_context";Context shell=online?GatewayUpstreamExperiment.shellContext(c):c;
   stage="services";cm=shell.getSystemService(ConnectivityManager.class);tm=shell.getSystemService("tethering");manager=c.getSystemService("test_network");
   if(cm==null||tm==null||manager==null)throw new IllegalStateException("Required service unavailable");
   stage="baseline_tethering";requireNoTethering();if(online){stage="physical_baseline";ordinary=cm.getActiveNetwork();requireOnline();}
   stage="create";
   LinkAddress addr=LinkAddress.class.getConstructor(String.class).newInstance("203.0.113.1/30");LinkAddress addr6=online?LinkAddress.class.getConstructor(String.class).newInstance(GatewayOnlineConfig.LOCAL6):null;LinkAddress[] addresses=online?new LinkAddress[]{addr,addr6}:new LinkAddress[]{addr};Object t;
   try{t=call(manager,"createTunInterface",new Class<?>[]{LinkAddress[].class},(Object)addresses);}
   catch(NoSuchMethodException old){t=call(manager,"createTunInterface",new Class<?>[]{java.util.Collection.class},java.util.Arrays.asList(addresses));}
   stage="descriptor";fd=(ParcelFileDescriptor)call(t,"getFileDescriptor",new Class<?>[0]);iface=(String)call(t,"getInterfaceName",new Class<?>[0]);
   if(fd==null||!fd.getFileDescriptor().valid()||!GatewayTunPolicy.testInterface(iface)||NetworkInterface.getByName(iface)==null)throw new IllegalStateException("Invalid TUN");
   stage="link_properties";LinkProperties lp=new LinkProperties();lp.setInterfaceName(iface);call(lp,"addLinkAddress",new Class<?>[]{LinkAddress.class},addr);
   Class<?> routeType=Class.forName("android.net.RouteInfo"),prefixType=Class.forName("android.net.IpPrefix");
   Object prefix=prefixType.getConstructor(String.class).newInstance("203.0.113.0/30");
   Object route=routeType.getConstructor(prefixType,InetAddress.class,String.class).newInstance(prefix,null,iface);
   call(lp,"addRoute",new Class<?>[]{routeType},route);
   if(online){
    call(lp,"addLinkAddress",new Class<?>[]{LinkAddress.class},addr6);
    for(String dest:new String[]{"2001:db8:15::/64",GatewayOnlineConfig.V4+"/32",GatewayOnlineConfig.V6+"/128"}){
     Object pr=prefixType.getConstructor(String.class).newInstance(dest);Object rr=routeType.getConstructor(prefixType,InetAddress.class,String.class).newInstance(pr,null,iface);call(lp,"addRoute",new Class<?>[]{routeType},rr);
    }
   }
   if(find()!=null)throw new IllegalStateException("Interface already registered");
   if(online){
    stage="lease";NetworkSpecifier spec=(NetworkSpecifier)Class.forName("android.net.TestNetworkSpecifier").getConstructor(String.class).newInstance(iface);
    NetworkRequest req=new NetworkRequest.Builder().clearCapabilities().addTransportType(7).setNetworkSpecifier(spec).build();
    onlineLease=new ConnectivityManager.NetworkCallback(){
     @Override public void onAvailable(Network n){leased.set(n);}
     @Override public void onLost(Network n){if(n.equals(leased.get()))leaseLost.set(true);}
    };
    leaseRequested=true;cm.requestNetwork(req,onlineLease);
   }
   stage="register";attempted=true;call(manager,"setupTestNetwork",new Class<?>[]{LinkProperties.class,boolean.class,IBinder.class},lp,true,lifetime);
   long until=SystemClock.elapsedRealtime()+4000;do{net=find();if(net!=null)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<until);
   stage="observe_registered";registered=net!=null;if(!registered)throw new IllegalStateException("Network not visible");
   if(online){stage="observe_lease";long end=SystemClock.elapsedRealtime()+4000;while(!net.equals(leased.get())&&!leaseLost.get()&&SystemClock.elapsedRealtime()<end)SystemClock.sleep(50);
    if(!net.equals(leased.get())||leaseLost.get())throw new IllegalStateException("Network lease unavailable");
    stage="verify_online";requireOnline();onlineV6Proof=verifyOnlineV6();requireOnline();
   }
   Thread watchdog=new Thread(()->{SystemClock.sleep(online?180000:30000);close();},"igla-packet-watchdog");watchdog.setDaemon(true);watchdog.start();
   return "PACKET_READY | UID=2000 | interface="+iface+" | network="+net+" | registered=true"+(online?" | localV6Proof="+onlineV6Proof:"");
  }catch(Exception e){return "FAIL_PACKET_OPEN | stage="+stage+" | error="+GatewayNetworkProbe.describe(e)+" | "+close();}
 }
 synchronized String exchange(){
  if(online||finished||!registered||exchanged||coreLoaned||fd==null||net==null)return "FAIL_PACKET_SESSION";
  exchanged=true;
  DatagramSocket socket=null;String stage="baseline_tethering",error="";
  boolean outbound=false,inbound=false;int tx=0,rx=0,txBytes=0,rxBytes=0;
  long until;
  try{
   requireNoTethering();
   if(!net.equals(find()))throw new IllegalStateException("Test network changed");
   stage="send";
   byte[] nonce=new byte[24];new SecureRandom().nextBytes(nonce);
   socket=new DatagramSocket(null);net.bindSocket(socket);socket.bind(new InetSocketAddress(InetAddress.getByAddress(GatewayPacketProof.LOCAL),0));socket.setSoTimeout(3500);
   InetAddress peer=InetAddress.getByAddress(GatewayPacketProof.PEER);
   socket.send(new DatagramPacket(nonce,nonce.length,peer,GatewayPacketProof.PORT));
   stage="read";byte[] buf=new byte[4096];StructPollfd poll=new StructPollfd();poll.fd=fd.getFileDescriptor();poll.events=(short)OsConstants.POLLIN;
   until=SystemClock.elapsedRealtime()+3500;
   do{
    if(Os.poll(new StructPollfd[]{poll},250)>0&&(poll.revents&OsConstants.POLLIN)!=0){
     int n=Os.read(fd.getFileDescriptor(),buf,0,buf.length);
     if(GatewayPacketProof.matches(buf,n,socket.getLocalPort(),nonce)){outbound=true;tx=1;txBytes=n;break;}
    }
   }while(SystemClock.elapsedRealtime()<until);
   if(!outbound)throw new IllegalStateException("No matching UDP on TUN");
   stage="reply";byte[] reply=GatewayPacketProof.reply(socket.getLocalPort(),nonce);
   if(Os.write(fd.getFileDescriptor(),reply,0,reply.length)!=reply.length)throw new IllegalStateException("Short TUN write");
   DatagramPacket packet=new DatagramPacket(new byte[128],128);socket.receive(packet);
   inbound=peer.equals(packet.getAddress())&&packet.getPort()==GatewayPacketProof.PORT&&packet.getLength()==nonce.length&&Arrays.equals(nonce,Arrays.copyOfRange(packet.getData(),packet.getOffset(),packet.getOffset()+packet.getLength()));
   if(inbound){rx=1;rxBytes=reply.length;}else throw new IllegalStateException("Invalid UDP reply");
  }catch(Exception e){error=stage+":"+GatewayNetworkProbe.describe(e);}
  finally{if(socket!=null)socket.close();}
  return (outbound&&inbound&&error.isEmpty()?"PACKET_EXCHANGE_OK":"FAIL_PACKET_EXCHANGE")+" | txPackets="+tx+" | rxPackets="+rx+" | txBytes="+txBytes+" | rxBytes="+rxBytes+(error.isEmpty()?"":" | exchangeError="+error);
 }
 synchronized ParcelFileDescriptor loanCoreFd()throws Exception{
  if(!GatewayCoreQaPolicy.allowed()||android.os.Process.myUid()!=2000||finished||!registered||exchanged||coreLoaned||fd==null)throw new SecurityException("Isolated core fixture only");
  requireNoTethering();if(!net.equals(find()))throw new IllegalStateException("Test network changed");if(online)requireOnline();
  upstreamObserver=GatewayUpstreamObserver.open(tm,net);
  ParcelFileDescriptor duplicate=ParcelFileDescriptor.dup(fd.getFileDescriptor());coreLoaned=true;return duplicate;
 }
 private void logCoreLink(String phase){
  try{
   NetworkInterface nic=NetworkInterface.getByName(iface);
   android.util.Log.i("IglaGatewayProbe","CORE_LINK phase="+phase+" iface="+iface+" present="+(nic!=null)+" up="+(nic!=null&&nic.isUp())+" fdValid="+(fd!=null&&fd.getFileDescriptor().valid())+" registered="+(find()!=null));
  }catch(Exception e){android.util.Log.w("IglaGatewayProbe","CORE_LINK_ERROR "+GatewayNetworkProbe.describe(e));}
 }
 synchronized String coreExchange(){
  if(online||!GatewayCoreQaPolicy.allowed()||!coreLoaned||finished||!registered||exchanged||net==null)return "FAIL_PACKET_SESSION";
  exchanged=true;boolean tx=false,rx=false;String error="";
  try(DatagramSocket socket=new DatagramSocket(null)){
   requireNoTethering();if(!net.equals(find()))throw new IllegalStateException("Test network changed");
   if(upstreamObserver==null)throw new IllegalStateException("Upstream observer missing");
   upstreamObserver.requireIdle();
   logCoreLink("before_send");byte[] nonce=new byte[24];new SecureRandom().nextBytes(nonce);
   InetAddress peer=InetAddress.getByAddress(GatewayPacketProof.PEER);
   net.bindSocket(socket);socket.bind(new InetSocketAddress(InetAddress.getByAddress(GatewayPacketProof.LOCAL),0));socket.setSoTimeout(6000);
   socket.send(new DatagramPacket(nonce,nonce.length,peer,GatewayPacketProof.PORT));tx=true;
   DatagramPacket reply=new DatagramPacket(new byte[128],128);socket.receive(reply);
   rx=peer.equals(reply.getAddress())&&reply.getPort()==GatewayPacketProof.PORT&&Arrays.equals(GatewayCoreQaPolicy.response(nonce),Arrays.copyOfRange(reply.getData(),reply.getOffset(),reply.getOffset()+reply.getLength()));
   if(!rx)throw new IllegalStateException("Core fixture challenge mismatch");
   upstreamObserver.requireIdle();
  }catch(Exception e){error=GatewayNetworkProbe.describe(e);}
  logCoreLink("after_exchange");
  return (tx&&rx&&error.isEmpty()?"PACKET_EXCHANGE_OK":"FAIL_CORE_EXCHANGE")+" | txPackets="+(tx?1:0)+" | rxPackets="+(rx?1:0)+" | txBytes="+(tx?24:0)+" | rxBytes="+(rx?24:0)+" | counterSource=udp_payload"+(error.isEmpty()?"":" | exchangeError="+error);
 }
 private String verifyOnlineV6()throws Exception{
  // No core or ordinary tethering exists yet. Prove the local bidirectional IPv6 path
  // with a nonce and a synthetic reply on this exact test FD, never a physical network.
  requireOnline();
  InetAddress local=InetAddress.getByName(GatewayOnlineConfig.LOCAL6.split("/")[0]),remote=InetAddress.getByName(GatewayOnlineConfig.V6);
  byte[] nonce=new byte[16];new SecureRandom().nextBytes(nonce);boolean tx=false,rx=false;String stage="bind";
  try(DatagramSocket sock=new DatagramSocket(null)){
   net.bindSocket(sock);sock.bind(new InetSocketAddress(local,0));sock.setSoTimeout(2000);sock.connect(remote,53);
   stage="send";sock.send(new DatagramPacket(nonce,nonce.length));stage="capture";
   byte[] buf=new byte[4096];StructPollfd poll=new StructPollfd();poll.fd=fd.getFileDescriptor();poll.events=(short)OsConstants.POLLIN;long until=SystemClock.elapsedRealtime()+2500;
   while(SystemClock.elapsedRealtime()<until){requireOnline();if(Os.poll(new StructPollfd[]{poll},150)<=0||(poll.revents&OsConstants.POLLIN)==0)continue;
    int n=Os.read(fd.getFileDescriptor(),buf,0,buf.length);byte[] response=GatewayOnlineV6Packet.reply(buf,n,local.getAddress(),remote.getAddress(),sock.getLocalPort(),nonce);if(response==null)continue;
    tx=true;stage="inject";if(Os.write(fd.getFileDescriptor(),response,0,response.length)!=response.length)throw new java.io.IOException("short write");break;
   }
   if(!tx)return "FAIL_NO_TUN_PACKET";
   stage="receive";DatagramPacket reply=new DatagramPacket(new byte[128],128);sock.receive(reply);rx=remote.equals(reply.getAddress())&&reply.getPort()==53&&Arrays.equals(GatewayCoreQaPolicy.response(nonce),Arrays.copyOf(reply.getData(),reply.getLength()));
   return rx?"PASS_BIDIRECTIONAL":"FAIL_REPLY_MISMATCH";
  }catch(Exception e){return "FAIL_"+stage+"_"+e.getClass().getSimpleName();}finally{requireOnline();}
 }
 private void requireOnline()throws Exception{
  requireNoTethering();
  if(ordinary==null||!ordinary.equals(cm.getActiveNetwork()))throw new SecurityException("Physical default changed");
  NetworkCapabilities caps=cm.getNetworkCapabilities(ordinary);
  if(caps==null||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||!(caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)||caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)))throw new SecurityException("No validated mobile/Wi-Fi uplink");
  for(Network n:cm.getAllNetworks()){NetworkCapabilities nc=cm.getNetworkCapabilities(n);if(nc!=null&&nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new SecurityException("VPN present");}
  if(registered&&(net==null||!net.equals(find())||(online&&(!net.equals(leased.get())||leaseLost.get()))))throw new SecurityException("TEST network lost");
  if(upstreamObserver!=null)upstreamObserver.requireIdle();
 }
 synchronized String onlineExchange(boolean stop){return onlineExchange(stop,false);}
 synchronized String onlineExchange(boolean stop,boolean ipv4Only){
  if(!online||!coreLoaned||finished||!registered||net==null||onlineStages>=4||stop!=(onlineStages%2==1))return "FAIL_ONLINE_SEQUENCE";
  try{requireOnline();onlineStages++;
   if(stop){
    String result=GatewayOnlineProbe.stopped(net,()->{requireOnline();return null;});
    // Discard only our owned synthetic TUN queue after native stop, never write to it.
    int discarded=0;byte[] buf=new byte[4096];StructPollfd poll=new StructPollfd();poll.fd=fd.getFileDescriptor();poll.events=(short)OsConstants.POLLIN;
    for(int i=0;i<256;i++){requireOnline();if(Os.poll(new StructPollfd[]{poll},0)<=0||(poll.revents&OsConstants.POLLIN)==0)break;if(Os.read(fd.getFileDescriptor(),buf,0,buf.length)<=0)break;discarded++;}
    return result+" | discardedAfterStop="+discarded;
   }
   GatewayOnlineProbe.Result r=GatewayOnlineProbe.run(net,()->{requireOnline();return null;},ipv4Only);
   return "ONLINE_EXCHANGE | "+r.summary();
  }catch(Exception e){return "FAIL_ONLINE_EXCHANGE | error="+GatewayNetworkProbe.describe(e);}
 }
 synchronized String close(){
  if(finished)return cleanupReport;
  finished=true;
  boolean teardown=false,removed=false,closed=false,leaseReleased=!leaseRequested;String error="";
  try{
   if(leaseRequested&&cm!=null&&onlineLease!=null){try{cm.unregisterNetworkCallback(onlineLease);leaseReleased=true;}catch(Exception e){error+=";lease:"+GatewayNetworkProbe.describe(e);}}
   if(attempted&&manager!=null){
    if(net==null)net=find();
    if(net!=null){call(manager,"teardownTestNetwork",new Class<?>[]{Network.class},net);long until=SystemClock.elapsedRealtime()+2500;do{teardown=find()==null;if(teardown)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<until);}
   }
  }catch(Exception e){error="teardown:"+GatewayNetworkProbe.describe(e);}
  finally{
   if(fd!=null)try{fd.close();closed=true;}catch(Exception e){error+=";close:"+GatewayNetworkProbe.describe(e);}
   if(closed&&iface!=null)try{long until=SystemClock.elapsedRealtime()+1500;do{removed=NetworkInterface.getByName(iface)==null;if(removed)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<until);}catch(Exception e){error+=";interface:"+GatewayNetworkProbe.describe(e);}
   java.lang.ref.Reference.reachabilityFence(lifetime);
  }
  boolean upstreamObserved=false,upstreamIdle=false,upstreamCallbackClosed=false;
  if(upstreamObserver!=null){
   upstreamObserved=upstreamObserver.observed();
   try{upstreamObserver.requireIdle();upstreamIdle=upstreamObserver.idle();}catch(Exception e){error+=";upstream:"+GatewayNetworkProbe.describe(e);}
   finally{try{upstreamObserver.close();upstreamCallbackClosed=upstreamObserver.closed();}catch(Exception e){error+=";upstreamClose:"+GatewayNetworkProbe.describe(e);}}
   upstreamIdle=upstreamIdle&&upstreamObserver.idle()&&!upstreamObserver.selected();
   android.util.Log.i("IglaGatewayProbe","GATEWAY_UPSTREAM_LIFECYCLE observed="+upstreamObserved+" idle="+upstreamIdle+" callbackClosed="+upstreamCallbackClosed+" selected="+upstreamObserver.selected());
  }
  cleanupReport="PACKET_CLEANUP | teardown="+teardown+" | closed="+closed+" | removed="+removed+" | leaseReleased="+leaseReleased+" | upstreamObserved="+upstreamObserved+" | upstreamIdle="+upstreamIdle+" | upstreamCallbackClosed="+upstreamCallbackClosed+(error.isEmpty()?"":" | cleanupError="+error);
  return cleanupReport;
 }
}
