package pro.igla.vpn;
import android.content.Context;
import android.net.*;
import android.os.*;
import android.system.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.Callable;
/** Native cores own the real test TUN, only fixed test destinations are routed.
 * A nonce-matched client report plus independently measured core egress is required.
 * Client firewall is a prerequisite, not remotely attested. */
final class GatewayExternalFixture {
 interface Check { void run()throws Exception; }
 private static final java.nio.charset.Charset ASCII=StandardCharsets.US_ASCII;
 private static String nonce(){return UUID.randomUUID().toString().replace("-","");}
 private static boolean hex(String s){return s!=null&&s.matches("[0-9a-f]{32}");}
 private static String speedIp(Network n)throws Exception{
  for(InetAddress a:n.getAllByName(GatewayExternalPolicy.SPEED_HOST))if(a instanceof Inet4Address&&GatewayExternalPolicy.publicV4(a.getHostAddress()))return a.getHostAddress();
  throw new java.io.IOException("SPEED_IPV4_UNAVAILABLE");
 }
 private static final class Stage implements AutoCloseable {
  final DatagramSocket sock;
  final String challenge=nonce(),speed;
  final Check guard;
  final Callable<String> coreProbe;
  String clientNonce,detail="not_run";InetAddress peer;int peerPort;
  boolean passed;
  Stage(String speed,Check guard,Callable<String> probe)throws Exception{
   this.speed=speed;this.guard=guard;this.coreProbe=probe;
   sock=new DatagramSocket(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),0));sock.setSoTimeout(350);
  }
  String exchange()throws Exception{
   guard.run();String proof=coreProbe.call();guard.run();
   String expected=GatewayTunPolicy.field(proof,"ip"),direct=GatewayTunPolicy.field(proof,"direct");
   if(!proof.startsWith("EXTERNAL_CORE_EGRESS | ")||!GatewayExternalPolicy.egress(direct,expected,expected))throw new SecurityException("EGRESS_NOT_DISTINCT");
   long end=SystemClock.elapsedRealtime()+105000,doneAt=0;String ack=null;
   while(SystemClock.elapsedRealtime()<end){
    guard.run();if(doneAt!=0&&SystemClock.elapsedRealtime()-doneAt>1100)break;
    DatagramPacket packet=new DatagramPacket(new byte[512],512);try{sock.receive(packet);}catch(SocketTimeoutException ignored){continue;}
    if(!packet.getAddress().isLoopbackAddress())continue;
    String msg=new String(packet.getData(),packet.getOffset(),packet.getLength(),ASCII);String[] fields=msg.split(":",-1);
    if(fields.length==2&&fields[0].equals("HELLO")&&hex(fields[1])){
     if(clientNonce==null){clientNonce=fields[1];peer=packet.getAddress();peerPort=packet.getPort();}
     if(clientNonce.equals(fields[1])&&peer.equals(packet.getAddress())&&peerPort==packet.getPort())send("READY:"+clientNonce+":"+challenge+":"+speed,packet);
    }else if(fields.length==10&&fields[0].equals("DONE")&&clientNonce!=null&&clientNonce.equals(fields[1])&&challenge.equals(fields[2])&&peer.equals(packet.getAddress())&&peerPort==packet.getPort()){
     if(ack!=null){send(ack,packet);continue;}
     try{
      String ip=fields[3],v6=fields[9];int mask=Integer.parseInt(fields[4]),down=Integer.parseInt(fields[5]),up=Integer.parseInt(fields[6]);long dm=Long.parseLong(fields[7]),um=Long.parseLong(fields[8]);
      boolean match=GatewayExternalPolicy.egress(direct,expected,ip),metrics=GatewayExternalPolicy.metrics(mask,down,up,dm,um,v6);
      passed=match&&metrics;
      detail="mask="+mask+",egressMatch="+match+",expectedEgress="+expected+",clientEgress="+(GatewayExternalPolicy.publicV4(ip)?ip:"invalid")+",v6="+(v6.matches("[A-Z_]{1,32}")?v6:"invalid")+",downBytes="+down+",upBytes="+up+",downMs="+dm+",upMs="+um+",sampleDownMbps="+(dm>0?Math.round(down*8.0/dm/10.0)/100.0:0)+",sampleUpMbps="+(um>0?Math.round(up*8.0/um/10.0)/100.0:0);
      ack="ACK:"+clientNonce+":"+challenge;send(ack,packet);doneAt=SystemClock.elapsedRealtime();
     }catch(NumberFormatException ignored){}
    }
   }
   return detail;
  }
  void send(String text,DatagramPacket packet)throws Exception{byte[] b=text.getBytes(ASCII);sock.send(new DatagramPacket(b,b.length,packet.getAddress(),packet.getPort()));}
  public void close(){sock.close();}
 }
 private static String afterStop(ParcelFileDescriptor fd,int port,String n,String challenge,Check guard)throws Exception{
  if(n==null)return "NO_CLIENT";byte[] b=new byte[4096];StructPollfd poll=new StructPollfd();poll.fd=fd.getFileDescriptor();poll.events=(short)OsConstants.POLLIN;
  long end=SystemClock.elapsedRealtime()+22000;
  while(SystemClock.elapsedRealtime()<end){guard.run();if(Os.poll(new StructPollfd[]{poll},180)<=0||(poll.revents&OsConstants.POLLIN)==0)continue;int k=Os.read(fd.getFileDescriptor(),b,0,b.length);
   if(GatewayExternalPolicy.marker(b,k,port,"STOP:"+n+":"+challenge+":LEAK"))return "RESPONSE_AFTER_STOP";
   if(GatewayExternalPolicy.marker(b,k,port,"STOP:"+n+":"+challenge+":OK"))return "TEST_SILENCE_AND_RAW_MARKER";
  }return "MARKER_MISSING";
 }
 static String run(Context context,ParcelFileDescriptor master,Profile profile,Callable<String> observe,Callable<String> coreProbe)throws Exception{
  if(!GatewayCoreQaPolicy.deviceAllowed()||!GatewayOfflinePolicy.enabled()||master==null||!master.getFileDescriptor().valid())throw new SecurityException("External QA only");
  ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);Network uplink=cm.getActiveNetwork();
  if(uplink==null)throw new SecurityException("Mobile uplink required");
  Check guard=()->{GatewayOnlineCore.require(context,uplink);if(!"EXTERNAL_GUARD_OK".equals(observe.call()))throw new SecurityException("External session lost");};
  guard.run();String speed=speedIp(uplink);guard.run();StringBuilder result=new StringBuilder();
  for(int i=0;i<2;i++){
   boolean sing=i==1;int port=sing?GatewayExternalPolicy.S_PORT:GatewayExternalPolicy.X_PORT;String name=sing?"singBox":"xray";guard.run();
   try(Stage stage=new Stage(speed,guard,coreProbe)){
    String config=GatewayOnlineConfig.createExternal(profile,sing,speed,port,stage.sock.getLocalPort());String detail;
    try(ParcelFileDescriptor loan=ParcelFileDescriptor.dup(master.getFileDescriptor())){
     detail=sing?GatewayCoreFixture.singConfigured(context,loan,config,stage::exchange,false,uplink):GatewayCoreFixture.xrayConfigured(context,loan,config,stage::exchange,false,uplink);
    }
    guard.run();String stop=afterStop(master,port+1,stage.clientNonce,stage.challenge,guard);
    boolean ok=stage.passed&&"TEST_SILENCE_AND_RAW_MARKER".equals(stop);
    result.append(name).append('=').append(detail).append(",stop=").append(stop).append(",pass=").append(ok).append(" | ");
    if(!ok)return "FAIL_EXTERNAL_CORES | "+result;
   }catch(Exception e){return "FAIL_EXTERNAL_CORES | "+result+name+"Error="+e.getClass().getSimpleName();}
  }
  return "CORE_EXTERNAL_OK | "+result+"switchVerified=true | clientIsolationAttested=false | productionKillSwitch=false";
 }
 private GatewayExternalFixture(){}
}
