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
 private static String xrayConfig(int port)throws Exception{
  return obj("{\"log\":{\"loglevel\":\"warning\"},\"inbounds\":[{\"protocol\":\"tun\",\"tag\":\"tun\",\"settings\":{\"name\":\"gatewayqa\",\"mtu\":1500}}],\"outbounds\":[{\"protocol\":\"blackhole\",\"tag\":\"block\"},{\"protocol\":\"freedom\",\"tag\":\"fixture\",\"settings\":{\"redirect\":\"127.0.0.1:"+port+"\"}}],\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"tun\"],\"network\":\"udp\",\"ip\":[\"203.0.113.2/32\"],\"port\":\"49153\",\"outboundTag\":\"fixture\"}]}}").toString();
 }
 private static String singConfig(int port)throws Exception{
  return obj("{\"log\":{\"level\":\"warn\"},\"inbounds\":[{\"type\":\"tun\",\"tag\":\"tun\",\"address\":[\"203.0.113.1/30\"],\"mtu\":1500,\"auto_route\":true,\"stack\":\"gvisor\"}],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"fixture\"}],\"route\":{\"rules\":[{\"inbound\":\"tun\",\"network\":\"udp\",\"ip_cidr\":[\"203.0.113.2/32\"],\"port\":[49153],\"action\":\"route\",\"outbound\":\"fixture\",\"override_address\":\"127.0.0.1\",\"override_port\":"+port+"},{\"action\":\"reject\"}],\"final\":\"fixture\"}}").toString();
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
    if("Xray".equals(engine))result=xray(context,fd,echo.getLocalPort(),exchange);
    else if("sing-box".equals(engine))result=sing(context,fd,echo.getLocalPort(),exchange);
    else throw new IllegalArgumentException("Engine");
    if(!result.startsWith("PACKET_EXCHANGE_OK"))return result;
    server.get(3,TimeUnit.SECONDS);
    if(received.get()!=1)throw new IllegalStateException("Missing actual core echo");
    android.util.Log.i("IglaGatewayQA","CORE_ECHO_PASS engine="+engine+" received="+received.get());
    return result;
   }finally{echo.close();server.cancel(true);}
  }
 }
 private static String xray(Context context,ParcelFileDescriptor fd,int port,Callable<String> exchange)throws Exception{
  Seq.setContext(context);Libv2ray.initCoreEnv(context.getFilesDir().getAbsolutePath(),"");
  Class<?> protector=Class.forName("io.nekohasekai.libv2ray.SocketProtector");
  java.lang.reflect.Method setter=Libv2ray.class.getMethod("setSocketProtector",protector);
  Object callback=Proxy.newProxyInstance(protector.getClassLoader(),new Class<?>[]{protector},(p,m,a)->{
   if("protect".equals(m.getName()))return true; // No VPN present; fixed loopback-only config.
   if("resolveHost".equals(m.getName()))return "";
   return defaultResult(m.getReturnType());
  });
  setter.invoke(null,callback);
  CoreController core=null;
  try{
   core=Libv2ray.newCoreController(new CoreCallbackHandler(){public long startup(){return 0;}public long shutdown(){return 0;}public long onEmitStatus(long code,String message){return 0;}});
   core.startLoop(xrayConfig(port),fd.getFd());
   if(!core.getIsRunning())throw new IllegalStateException("Xray fixture not running");
   return exchange.call();
  }finally{try{if(core!=null)core.stopLoop();}finally{setter.invoke(null,new Object[]{null});}}
 }
 private static String sing(Context context,ParcelFileDescriptor fd,int port,Callable<String> exchange)throws Exception{
  Seq.setContext(context);
  java.io.File dir=new java.io.File(context.getNoBackupFilesDir(),"gateway-core-qa");if(!dir.isDirectory()&&!dir.mkdirs())throw new java.io.IOException("Fixture directory");
  SetupOptions options=new SetupOptions();options.setBasePath(dir.getAbsolutePath());options.setWorkingPath(dir.getAbsolutePath());options.setTempPath(context.getCacheDir().getAbsolutePath());options.setFixAndroidStack(true);options.setCommandServerListenPort(0);Libbox.setup(options);
  AtomicBoolean opened=new AtomicBoolean();
  PlatformInterface platform=(PlatformInterface)Proxy.newProxyInstance(PlatformInterface.class.getClassLoader(),new Class<?>[]{PlatformInterface.class},(p,m,a)->{
   switch(m.getName()){
    case "openTun":if(!opened.compareAndSet(false,true))throw new IllegalStateException("Duplicate native TUN");return fd.getFd();
    case "usePlatformAutoDetectInterfaceControl":return true;
    case "autoDetectInterfaceControl":return null; // Only loopback fixture sockets.
    case "getInterfaces":return new NetworkInterfaceIterator(){public boolean hasNext(){return false;}public io.nekohasekai.libbox.NetworkInterface next(){throw new java.util.NoSuchElementException();}};
    case "startDefaultInterfaceMonitor":case "closeDefaultInterfaceMonitor":case "registerMyInterface":case "clearDNSCache":return null;
    default:return defaultResult(m.getReturnType());
   }
  });
  CommandServerHandler handler=(CommandServerHandler)Proxy.newProxyInstance(CommandServerHandler.class.getClassLoader(),new Class<?>[]{CommandServerHandler.class},(p,m,a)->defaultResult(m.getReturnType()));
  CommandServer server=null;
  try{
   String config=singConfig(port);Libbox.checkConfig(config);server=Libbox.newCommandServer(handler,platform);server.start();server.startOrReloadService(config,new OverrideOptions());
   if(!opened.get())throw new IllegalStateException("sing-box did not take external TUN");
   return exchange.call();
  }finally{if(server!=null)try{server.closeService();}finally{server.close();}}
 }
}
