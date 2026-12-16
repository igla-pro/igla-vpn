package pro.igla.vpn;

import android.content.Context;
import android.net.*;
import android.os.*;
import android.system.*;
import java.net.*;
import java.util.Arrays;
import java.security.SecureRandom;

/** Bounded two-way local TEST-NET UDP proof. Does not select upstream,
 * start tethering, use a public endpoint, or start a VPN engine. */
final class GatewayPacketProbe {
 private static Object call(Object o,String m,Class<?>[] p,Object... a)throws Exception{return o.getClass().getMethod(m,p).invoke(o,a);}
 private static Network find(ConnectivityManager cm,String iface){
  for(Network n:cm.getAllNetworks()){LinkProperties p=cm.getLinkProperties(n);if(p!=null&&iface.equals(p.getInterfaceName()))return n;}return null;
 }
 static String run(Context c){
  if(c==null||Build.VERSION.SDK_INT!=35||android.os.Process.myUid()!=2000)return "FAIL_PACKET_PERMISSION";
  for(String p:new String[]{"MANAGE_TEST_NETWORKS","NETWORK_SETTINGS","TETHER_PRIVILEGED"})
   if(c.checkSelfPermission("android.permission."+p)!=0)return "FAIL_PACKET_PERMISSION";
  Object tm=null,manager=null;ConnectivityManager cm=null;Network net=null,baseline=null;
  ParcelFileDescriptor fd=null;DatagramSocket socket=null;String iface=null,stage="baseline",error="";
  boolean registered=false,isolated=false,unchanged=false,outbound=false,inbound=false,teardown=false,removed=false,closed=false;
  int tx=0,rx=0,txBytes=0,rxBytes=0;long started=SystemClock.elapsedRealtime();
  Binder lifetime=new Binder();
  try{
   // ConnectivityManager uses the context's package attribution for capabilities.
   // The Shizuku system context may attribute calls to android (UID 1000).
   // Use only the actual shell package, after validating its UID.
   stage="shell_context";
   Context shell=c.createPackageContext("com.android.shell",0);
   if(!GatewayTunPolicy.observerIdentity(android.os.Process.myUid(),shell.getApplicationInfo().uid,shell.getPackageName()))
    throw new SecurityException("Shell context identity mismatch");
   android.app.AppOpsManager ops=shell.getSystemService(android.app.AppOpsManager.class);
   if(ops==null)throw new IllegalStateException("AppOps unavailable");
   ops.checkPackage(android.os.Process.myUid(),shell.getPackageName());
   android.util.Log.i("IglaGatewayProbe","Packet observer identity: "+shell.getPackageName()+" UID="+android.os.Process.myUid());
   cm=shell.getSystemService(ConnectivityManager.class);tm=c.getSystemService("tethering");manager=c.getSystemService("test_network");
   stage="baseline_services";
   if(cm==null||tm==null||manager==null)throw new IllegalStateException("Required service unavailable");
   stage="baseline_tethering";
   String[] active=(String[])call(tm,"getTetheredIfaces",new Class<?>[0]);
   if(active==null||active.length!=0)throw new IllegalStateException("Disable tethering");
   stage="baseline_active_network";
   baseline=cm.getActiveNetwork();
   stage="baseline_capabilities";
   NetworkCapabilities base=baseline==null?null:cm.getNetworkCapabilities(baseline);
   if(base!=null&&base.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new IllegalStateException("Disable VPN");
   stage="create";
   LinkAddress addr=LinkAddress.class.getConstructor(String.class).newInstance("203.0.113.1/30");Object t;
   try{t=call(manager,"createTunInterface",new Class<?>[]{LinkAddress[].class},(Object)new LinkAddress[]{addr});}
   catch(NoSuchMethodException old){t=call(manager,"createTunInterface",new Class<?>[]{java.util.Collection.class},java.util.Collections.singletonList(addr));}
   fd=(ParcelFileDescriptor)call(t,"getFileDescriptor",new Class<?>[0]);iface=(String)call(t,"getInterfaceName",new Class<?>[0]);
   if(fd==null||!fd.getFileDescriptor().valid()||!GatewayTunPolicy.testInterface(iface)||NetworkInterface.getByName(iface)==null)throw new IllegalStateException("Invalid TUN");
   LinkProperties lp=new LinkProperties();lp.setInterfaceName(iface);call(lp,"addLinkAddress",new Class<?>[]{LinkAddress.class},addr);
   Class<?> routeType=Class.forName("android.net.RouteInfo"),prefixType=Class.forName("android.net.IpPrefix");
   Object prefix=prefixType.getConstructor(String.class).newInstance("203.0.113.0/30");
   Object route=routeType.getConstructor(prefixType,InetAddress.class,String.class).newInstance(prefix,null,iface);
   call(lp,"addRoute",new Class<?>[]{routeType},route);
   stage="register";call(manager,"setupTestNetwork",new Class<?>[]{LinkProperties.class,boolean.class,IBinder.class},lp,true,lifetime);
   long until=SystemClock.elapsedRealtime()+4000;do{net=find(cm,iface);if(net!=null)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<until);
   registered=net!=null;if(!registered)throw new IllegalStateException("Network not visible");
   stage="test_capabilities";
   NetworkCapabilities nc=cm.getNetworkCapabilities(net);LinkProperties observed=cm.getLinkProperties(net);
   isolated=nc!=null&&nc.hasTransport(7)&&!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)&&observed!=null&&iface.equals(observed.getInterfaceName());
   unchanged=java.util.Objects.equals(baseline,cm.getActiveNetwork())&&!net.equals(baseline);
   if(!isolated||!unchanged)throw new IllegalStateException("Network isolation not verified");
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
   unchanged=java.util.Objects.equals(baseline,cm.getActiveNetwork());
  }catch(Exception e){error=stage+":"+GatewayNetworkProbe.describe(e);}
  finally{
   if(socket!=null)socket.close();
   if(net!=null&&manager!=null)try{call(manager,"teardownTestNetwork",new Class<?>[]{Network.class},net);long until=SystemClock.elapsedRealtime()+2500;do{teardown=find(cm,iface)==null;if(teardown)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<until);}catch(Exception e){error+=";teardown:"+GatewayNetworkProbe.describe(e);}
   if(fd!=null)try{fd.close();closed=true;}catch(Exception e){error+=";close:"+GatewayNetworkProbe.describe(e);}
   if(closed&&iface!=null)try{long until=SystemClock.elapsedRealtime()+1500;do{removed=NetworkInterface.getByName(iface)==null;if(removed)break;SystemClock.sleep(50);}while(SystemClock.elapsedRealtime()<until);}catch(Exception e){error+=";interface:"+GatewayNetworkProbe.describe(e);}
   if(cm!=null&&registered)try{unchanged=unchanged&&java.util.Objects.equals(baseline,cm.getActiveNetwork());}catch(Exception e){unchanged=false;error+=";baseline:"+GatewayNetworkProbe.describe(e);}
   java.lang.ref.Reference.reachabilityFence(lifetime);
  }
  boolean cleanup=registered&&teardown&&closed&&removed;
  String verdict=GatewayPacketProof.verdict(outbound,inbound,isolated,unchanged,cleanup);
  return (error.isEmpty()?verdict:verdict.startsWith("PASS")?"FAIL_EXCEPTION":verdict)+" | txPackets="+tx+" | rxPackets="+rx+" | txBytes="+txBytes+" | rxBytes="+rxBytes+" | isolated="+isolated+" | defaultUnchanged="+unchanged+" | cleanup="+cleanup+" | elapsed="+(SystemClock.elapsedRealtime()-started)+" ms | upstreamSelected=false | vpnForwarding=false | externalClient=false"+(error.isEmpty()?"":" | error="+error);
 }
 private GatewayPacketProbe(){}
}
