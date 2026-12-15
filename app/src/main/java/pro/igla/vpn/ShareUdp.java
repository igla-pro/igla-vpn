package pro.igla.vpn;
import java.io.*;
import java.net.*;
import java.util.concurrent.*;
import java.util.function.*;

/** Per-authenticated SOCKS TCP association. Only sends to the pinned peer and
 * the native core's loopback UDP relay; never resolves or dials destinations. */
final class ShareUdp implements AutoCloseable {
 private final DatagramSocket lan,core;
 private final InetAddress peer;
 private volatile int peerPort;
 private volatile boolean closed;
 private volatile long last=System.nanoTime();
 ShareUdp(ShareLan iface,Socket control,ShareProtocol.Request req,InetSocketAddress relay,Predicate<DatagramSocket> protect)throws IOException{
  peer=control.getInetAddress();peerPort=req.port;
  if(!iface.contains(peer)||(!"0.0.0.0".equals(req.host)&&!peer.getHostAddress().equals(req.host)))throw new IOException("UDP peer mismatch");
  lan=new DatagramSocket(null);DatagramSocket c=null;
  try{
   lan.bind(new InetSocketAddress(iface.address,0));
   if(!protect.test(lan))throw new IOException("LAN UDP protection failed");
   lan.setSoTimeout(20);
   c=new DatagramSocket(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),0));
   c.connect(relay);c.setSoTimeout(20);core=c;
  }catch(IOException|RuntimeException e){lan.close();if(c!=null)c.close();throw e;}
 }
 int port(){return lan.getLocalPort();}
 boolean alive(){return !closed&&System.nanoTime()-last<TimeUnit.SECONDS.toNanos(120);}
 void pump(BooleanSupplier valid,LongUnaryOperator pace,BiConsumer<Boolean,Integer> count){
  byte[] a=new byte[16385],b=new byte[16385];
  try{
   while(alive()&&valid.getAsBoolean()){
    DatagramPacket from=new DatagramPacket(a,a.length);
    try{
     lan.receive(from);
     if(peer.equals(from.getAddress())&&(peerPort==0||peerPort==from.getPort())&&ShareProtocol.validDatagram(a,from.getLength())){
      if(peerPort==0)peerPort=from.getPort();
      waitRate(pace.applyAsLong(from.getLength()),valid);
      if(!alive()||!valid.getAsBoolean())return;
      core.send(new DatagramPacket(a,from.getLength()));count.accept(true,from.getLength());last=System.nanoTime();
     }
    }catch(SocketTimeoutException ignored){}
    DatagramPacket response=new DatagramPacket(b,b.length);
    try{
     core.receive(response);
     if(peerPort!=0&&ShareProtocol.validDatagram(b,response.getLength())){
      waitRate(pace.applyAsLong(response.getLength()),valid);
      if(!alive()||!valid.getAsBoolean())return;
      lan.send(new DatagramPacket(b,response.getLength(),peer,peerPort));count.accept(false,response.getLength());last=System.nanoTime();
     }
    }catch(SocketTimeoutException ignored){}
   }
  }catch(IOException|InterruptedException ignored){}finally{close();}
 }
 private static void waitRate(long until,BooleanSupplier valid)throws InterruptedException{
  while(valid.getAsBoolean()&&System.nanoTime()<until)Thread.sleep(Math.min(20,Math.max(1,(until-System.nanoTime())/1000000)));
 }
 @Override public void close(){closed=true;lan.close();core.close();}
}
