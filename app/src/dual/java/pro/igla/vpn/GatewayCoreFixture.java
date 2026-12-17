package pro.igla.vpn;

import android.content.Context;
import android.os.ParcelFileDescriptor;
import java.net.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.lang.reflect.Proxy;
import org.json.*;
import go.Seq;
import io.nekohasekai.libv2ray.*;
import io.nekohasekai.libbox.*;

/** Disposable emulator-only native TUN fixture. Fixed reserved destination,
 * fixed loopback echo target, no user profiles, no normal-network fallback. */
final class GatewayCoreFixture {
 static GatewayTunProbeClient.CoreFixture create(String engine){
  if(!GatewayCoreQaPolicy.allowed())throw new SecurityException("Core QA only");
  return (context,fd,exchange)->run(engine,context,fd,exchange);
 }
 private static Object defaultResult(Class<?> type){
  if(type==boolean.class)return false;if(type==int.class)return 0;if(type==long.class)return 0L;if(type==byte.class)return (byte)0;if(type==short.class)return (short)0;return null;
 }
 private static JSONObject obj(String json)throws Exception{return new JSONObject(json);}
 private static String xrayConfig(int port,boolean offline)throws Exception{
  return obj("{\"log\":{\"loglevel\":\"warning\"},\"inbounds\":[{\"protocol\":\"tun\",\"tag\":\"tun\",\"settings\":{\"name\":\"gatewayqa\",\"mtu\":1500}}],\"outbounds\":[{\"protocol\":\"blackhole\",\"tag\":\"block\"},{\"protocol\":\"freedom\",\"tag\":\"fixture\",\"settings\":{\"redirect\":\"127.0.0.1:"+port+"\"}}],\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"tun\"],\"network\":\"udp\",\"ip\":[\""+(offline?"198.51.100.42/32":"203.0.113.2/32")+"\"],\"port\":\""+(offline?"41413":"49153")+"\",\"outboundTag\":\"fixture\"}]}}").toString();
 }
 // The synthetic peer .2 is the implicit libbox DNS address when auto_route=true.
 // Disable only the fixture automatic DNS interception; the production VPN
 // keeps its normal DNS policy and the explicit fixture reject rule stays active.
 private static String singConfig(int port)throws Exception{
  return obj("{\"log\":{\"level\":\"debug\"},\"inbounds\":[{\"type\":\"tun\",\"tag\":\"tun\",\"address\":[\"203.0.113.1/30\"],\"mtu\":1500,\"auto_route\":true,\"dns_mode\":\"disabled\",\"stack\":\"system\"}],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"fixture\"}],\"route\":{\"rules\":[{\"inbound\":\"tun\",\"network\":\"udp\",\"ip_cidr\":[\"203.0.113.2/32\"],\"port\":[49153],\"action\":\"route\",\"outbound\":\"fixture\",\"override_address\":\"127.0.0.1\",\"override_port\":"+port+"},{\"action\":\"reject\"}],\"final\":\"fixture\"}}").toString();
 }
 private static String run(String engine,Context context,ParcelFileDescriptor fd,Callable<String> exchange)throws Exception{
  if(!GatewayCoreQaPolicy.allowed()||fd==null||!fd.getFileDescriptor().valid())throw new SecurityException("Invalid core fixture");
  try(DatagramSocket echo=new DatagramSocket(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),0))){
   echo.setSoTimeout(12000);AtomicInteger received=new AtomicInteger();
   FutureTask<Void> server=new FutureTask<>(()->{
    DatagramPacket p=new DatagramPacket(new byte[128],128);echo.receive(p);
    if(!p.getAddress().isLoopbackAddress()||p.getLength()!=24)throw new java.io.IOException("Unexpected fixture datagram");
    byte[] b=GatewayCoreQaPolicy.response(java.util.Arrays.copyOfRange(p.getData(),p.getOffset(),p.getOffset()+p.getLength()));
    received.incrementAndGet();echo.send(new DatagramPacket(b,b.length,p.getAddress(),p.getPort()));return null;
   });Thread worker=new Thread(server,"gateway-core-echo");worker.setDaemon(true);worker.start();
   String result;
   try{
    if("Xray".equals(engine))result=xray(context,fd,echo.getLocalPort(),exchange,false);
    else if("sing-box".equals(engine))result=sing(context,fd,echo.getLocalPort(),exchange);
    else throw new IllegalArgumentException("Engine");
    if(!result.startsWith("PACKET_EXCHANGE_OK"))return result+" | echoReceived="+received.get();
    server.get(3,TimeUnit.SECONDS);
    if(received.get()!=1)throw new IllegalStateException("Missing actual core echo");
    android.util.Log.i("IglaGatewayQA","CORE_ECHO_PASS engine="+engine+" received="+received.get());
    return result;
   }finally{echo.close();server.cancel(true);}
  }
 }
 static String offlineXray(Context context,ParcelFileDescriptor fd)throws Exception{
  if(!GatewayOfflinePolicy.enabled()||fd==null||!fd.getFileDescriptor().valid()||android.os.Process.myUid()<10000)throw new SecurityException("Invalid offline core fixture");
  try(DatagramSocket echo=new DatagramSocket(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),0))){
   return xray(context,fd,echo.getLocalPort(),()->{
    GatewayOfflineEcho protocol=new GatewayOfflineEcho();
    int echoPackets=0,loopbackPackets=0,echoReplies=0,rejected=0;
    long deadline=android.os.SystemClock.elapsedRealtime()+50000;
    echo.setSoTimeout(500);
    while(android.os.SystemClock.elapsedRealtime()<deadline){
     if(context.getSystemService(android.net.ConnectivityManager.class).getActiveNetwork()!=null)throw new SecurityException("Default network changed");
     DatagramPacket packet=new DatagramPacket(new byte[128],128);
     try{echo.receive(packet);}catch(SocketTimeoutException timeout){continue;}
     echoPackets++;
     if(!packet.getAddress().isLoopbackAddress()){rejected++;continue;}
     loopbackPackets++;
     String request=new String(packet.getData(),packet.getOffset(),packet.getLength(),java.nio.charset.StandardCharsets.US_ASCII);
     String response=protocol.receive(request,packet.getPort());
     if(protocol.done())return "CORE_ECHO_ACK_OK"+echoStats(echoPackets,loopbackPackets,echoReplies,rejected,true);
     if(response!=null){byte[] bytes=response.getBytes(java.nio.charset.StandardCharsets.US_ASCII);echo.send(new DatagramPacket(bytes,bytes.length,packet.getAddress(),packet.getPort()));echoReplies++;}
     else rejected++;
    }
    String reason=echoPackets==0?"FAIL_CORE_NO_ECHO_RX":echoReplies==0?"FAIL_CORE_NO_VALID_REQUEST":"FAIL_CORE_NO_CLIENT_CONFIRM";
    return reason+echoStats(echoPackets,loopbackPackets,echoReplies,rejected,false);
   },true);
  }
 }
 private static String echoStats(int packets,int loopback,int replies,int rejected,boolean confirmed){
  return " | echoRx="+packets+" | echoLoopbackRx="+loopback+" | echoTx="+replies+" | echoRejected="+rejected+" | echoConfirmed="+confirmed;
 }
 private static String xray(Context context,ParcelFileDescriptor fd,int port,Callable<String> exchange,boolean offline)throws Exception{
  return xrayConfigured(context,fd,xrayConfig(port,offline),exchange,offline);
 }
 static String xrayConfigured(Context context,ParcelFileDescriptor fd,String config,Callable<String> exchange,boolean offline)throws Exception{
  return xrayConfigured(context,fd,config,exchange,offline,null);
 }
 static String xrayConfigured(Context context,ParcelFileDescriptor fd,String config,Callable<String> exchange,boolean offline,android.net.Network uplink)throws Exception{
  Seq.setContext(context);Libv2ray.initCoreEnv(context.getFilesDir().getAbsolutePath(),"");
  Class<?> protector=Class.forName("io.nekohasekai.libv2ray.SocketProtector");
  java.lang.reflect.Method setter=Libv2ray.class.getMethod("setSocketProtector",protector);
  Object callback=Proxy.newProxyInstance(protector.getClassLoader(),new Class<?>[]{protector},(p,m,a)->{
   if("protect".equals(m.getName())){
    if(uplink==null)return true;
    try{GatewayOnlineCore.require(context,uplink);try(ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(((Number)a[0]).intValue())){uplink.bindSocket(copy.getFileDescriptor());}return true;}catch(Exception e){return false;}
   }
   if("resolveHost".equals(m.getName())){if(uplink==null)return "";try{GatewayOnlineCore.require(context,uplink);java.util.List<String> ips=new java.util.ArrayList<>();for(InetAddress ip:uplink.getAllByName((String)a[0]))ips.add(ip.getHostAddress());return String.join(",",ips);}catch(Exception e){return "";}}
   return defaultResult(m.getReturnType());
  });
  setter.invoke(null,callback);
  CoreController core=null;
  try{
   core=Libv2ray.newCoreController(new CoreCallbackHandler(){public long startup(){return 0;}public long shutdown(){return 0;}public long onEmitStatus(long code,String message){return 0;}});
   core.startLoop(config,fd.getFd());
   if(!core.getIsRunning())throw new IllegalStateException("Xray fixture not running");
   String result=exchange.call();
   if(!core.getIsRunning())throw new IllegalStateException("Xray stopped during fixture");
   return result;
  }finally{try{if(core!=null){core.stopLoop();if(offline&&core.getIsRunning())throw new IllegalStateException("Xray stop unverified");}}finally{setter.invoke(null,new Object[]{null});}}
 }
 private static StringIterator strings(java.util.List<String> values){return new StringIterator(){private int i;public boolean hasNext(){return i<values.size();}public int len(){return values.size();}public String next(){return values.get(i++);}};}
 private static String sing(Context context,ParcelFileDescriptor fd,int port,Callable<String> exchange)throws Exception{
  return singConfigured(context,fd,singConfig(port),exchange,false);
 }
 static String singConfigured(Context context,ParcelFileDescriptor fd,String fixtureConfig,Callable<String> exchange,boolean offline)throws Exception{
  return singConfigured(context,fd,fixtureConfig,exchange,offline,null);
 }
 static String singConfigured(Context context,ParcelFileDescriptor fd,String fixtureConfig,Callable<String> exchange,boolean offline,android.net.Network uplink)throws Exception{
  Seq.setContext(context);
  java.io.File dir=new java.io.File(context.getNoBackupFilesDir(),context instanceof GatewayPhoneVpnService?"gateway-phone-core":"gateway-core-qa");if(!dir.isDirectory()&&!dir.mkdirs())throw new java.io.IOException("Fixture directory");
  SetupOptions options=new SetupOptions();options.setBasePath(dir.getAbsolutePath());options.setWorkingPath(dir.getAbsolutePath());options.setTempPath(context.getCacheDir().getAbsolutePath());options.setFixAndroidStack(true);options.setCommandServerListenPort(0);Libbox.setup(options);
  // The native NetworkManager pauses when no default interface is published.
  // Observe the real ordinary network, never the isolated test TUN. This does
  // not modify the network or enable a direct fallback for the reserved packet.
  android.net.ConnectivityManager cm=context.getSystemService(android.net.ConnectivityManager.class);
  android.net.Network active=cm.getActiveNetwork();
  android.net.NetworkCapabilities caps=active==null?null:cm.getNetworkCapabilities(active);
  android.net.LinkProperties links=active==null?null:cm.getLinkProperties(active);
  if(offline&&active!=null)throw new SecurityException("Offline default present");
  if(!offline&&(caps==null||links==null||links.getInterfaceName()==null||!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)||!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)))throw new IllegalStateException("Ordinary fixture network unavailable");
  java.net.NetworkInterface device=java.net.NetworkInterface.getByName(offline?"lo":links.getInterfaceName());
  if(device==null||!device.isUp()||device.getIndex()<1)throw new IllegalStateException("Ordinary interface unavailable");
  io.nekohasekai.libbox.NetworkInterface underlying=new io.nekohasekai.libbox.NetworkInterface();
  underlying.setName(device.getName());underlying.setIndex(device.getIndex());underlying.setMTU(device.getMTU());
  underlying.setFlags(NetworkFlags.from(device.isUp(),device.isLoopback(),device.isPointToPoint(),device.supportsMulticast()));
  java.util.List<String> addresses=new java.util.ArrayList<>(),dns=new java.util.ArrayList<>();
  if(offline){addresses.add("127.0.0.1/8");addresses.add("::1/128");}
  else for(android.net.LinkAddress a:links.getLinkAddresses())addresses.add(a.getAddress().getHostAddress().split("%",2)[0]+"/"+a.getPrefixLength());
  if(!offline)for(InetAddress a:links.getDnsServers())dns.add(a.getHostAddress());
  underlying.setAddresses(strings(addresses));underlying.setDNSServer(strings(dns));
  underlying.setType(offline?Libbox.InterfaceTypeOther:caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)?Libbox.InterfaceTypeWIFI:caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)?Libbox.InterfaceTypeCellular:caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)?Libbox.InterfaceTypeEthernet:Libbox.InterfaceTypeOther);
  boolean metered=!offline&&!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED);underlying.setMetered(metered);
  AtomicBoolean opened=new AtomicBoolean(),monitorClosed=new AtomicBoolean();
  AtomicReference<Throwable> monitorError=new AtomicReference<>();
  CountDownLatch monitorReady=new CountDownLatch(1);
  AtomicReference<Thread> monitorWorker=new AtomicReference<>();
  PlatformInterface platform=(PlatformInterface)Proxy.newProxyInstance(PlatformInterface.class.getClassLoader(),new Class<?>[]{PlatformInterface.class},(p,m,a)->{
   switch(m.getName()){
    case "openTun":if(!opened.compareAndSet(false,true))throw new IllegalStateException("Duplicate native TUN");return fd.getFd();
    case "usePlatformAutoDetectInterfaceControl":return true;
    case "autoDetectInterfaceControl":
     if(uplink!=null){GatewayOnlineCore.require(context,uplink);try(ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(((Number)a[0]).intValue())){uplink.bindSocket(copy.getFileDescriptor());}}return null;
    case "getInterfaces":return new NetworkInterfaceIterator(){private boolean used;public boolean hasNext(){return !used;}public io.nekohasekai.libbox.NetworkInterface next(){if(used)throw new java.util.NoSuchElementException();used=true;return underlying;}};
    case "startDefaultInterfaceMonitor":
     InterfaceUpdateListener listener=(InterfaceUpdateListener)a[0];
     Thread monitor=new Thread(()->{
      try{if(!monitorClosed.get()){listener.updateDefaultInterface(device.getName(),device.getIndex(),metered,false);android.util.Log.i("IglaGatewayQA","CORE_MONITOR_READY engine=sing-box interface="+device.getName());}}
      catch(Throwable e){monitorError.set(e);}
      finally{monitorReady.countDown();}
     },"gateway-core-monitor");
     monitor.setDaemon(true);monitorWorker.set(monitor);monitor.start();return null;
    case "closeDefaultInterfaceMonitor":monitorClosed.set(true);return null;
    case "registerMyInterface":android.util.Log.i("IglaGatewayQA","CORE_TUN engine=sing-box interface="+a[0]);return null;
    case "findConnectionOwner":
     // libbox dereferences a successful result; null with no error panics.
     // The shell-owned synthetic flow has no app-visible owner. Report the
     // lookup failure via the declared gomobile error, never invent a UID.
     android.util.Log.i("IglaGatewayQA","CORE_OWNER_UNAVAILABLE engine=sing-box");
     throw new java.io.IOException("Owner unavailable for isolated fixture");
    case "clearDNSCache":return null;
    default:return defaultResult(m.getReturnType());
   }
  });
  CommandServerHandler handler=(CommandServerHandler)Proxy.newProxyInstance(CommandServerHandler.class.getClassLoader(),new Class<?>[]{CommandServerHandler.class},(p,m,a)->{
   if(uplink==null&&"writeDebugMessage".equals(m.getName())&&a!=null&&a.length==1)android.util.Log.d("IglaGatewayQA","CORE_NATIVE sing-box "+a[0]);
   return defaultResult(m.getReturnType());
  });
  CommandServer server=null;
  try{
   java.io.File log=new java.io.File(dir,"core-fixture.log");if(log.exists()&&!log.delete())throw new java.io.IOException("Cannot clear fixture log");
   JSONObject root=obj(fixtureConfig);if(uplink==null)root.getJSONObject("log").put("output",log.getAbsolutePath());else root.getJSONObject("log").put("disabled",true);String config=root.toString();
   android.util.Log.i("IglaGatewayQA","CORE_STACK engine=sing-box stack=system dns_mode=disabled");Libbox.checkConfig(config);server=Libbox.newCommandServer(handler,platform);server.start();server.startOrReloadService(config,new OverrideOptions());
   if(!opened.get())throw new IllegalStateException("sing-box did not take external TUN");
   if(!monitorReady.await(5,TimeUnit.SECONDS)||monitorError.get()!=null||monitorClosed.get())throw new IllegalStateException("sing-box monitor failed",monitorError.get());
   if(!java.util.Objects.equals(active,cm.getActiveNetwork()))throw new IllegalStateException("Ordinary fixture network changed");
   android.util.Log.i("IglaGatewayQA","CORE_NATIVE_FD engine=sing-box valid="+fd.getFileDescriptor().valid()+" fd="+fd.getFd());
   return exchange.call();
  }finally{
   monitorClosed.set(true);
   try{if(server!=null)try{server.closeService();}finally{server.close();}}
   finally{
    Thread m=monitorWorker.get();if(m!=null)m.join(1000);
    java.io.File log=new java.io.File(dir,"core-fixture.log");
    if(uplink==null&&log.isFile())try(java.io.BufferedReader reader=new java.io.BufferedReader(new java.io.FileReader(log))){
     String line;int count=0;while((line=reader.readLine())!=null&&count++<200)android.util.Log.i("IglaGatewayQA","CORE_FILE sing-box "+line);
    }catch(java.io.IOException e){android.util.Log.w("IglaGatewayQA","CORE_FILE_READ "+e.getClass().getSimpleName());}
    else android.util.Log.w("IglaGatewayQA","CORE_FILE_MISSING");
   }
  }
 }
}
