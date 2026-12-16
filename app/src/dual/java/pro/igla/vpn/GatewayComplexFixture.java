package pro.igla.vpn;

import android.content.Context;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.net.ssl.*;
import org.json.*;

/** Diagnostic only. Every permitted outbound is redirected to a bound loopback fixture.
 * The embedded key is PUBLIC TEST MATERIAL; never use for production TLS. */
final class GatewayComplexFixture {
 static final String DEST="198.51.100.42";
 static final int ALL=255, SIZE=262144;
 private static final String KEY="MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgsrt5X8FoKazfyAdrk+paCk+b/Y3LiLh+h5EtPz73WaahRANCAASHu85q+q7kiHOjr0HkOEa13+eE08VYEyFjocFkgMZ+93UofbfoI1uZ6IVx3xRi0DI/Ohs1a0KGhdRER5LLJnaW";
 private static final String CERT="MIIBszCCAVqgAwIBAgIUAxtCTTdrsrc98G8ZGcVv6pJxckwwCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcaWdsYS1vZmZsaW5lLWZpeHR1cmUuaW52YWxpZDAeFw0yNjEyMTYyMzA0NTdaFw0zNjEyMTMyMzA0NTdaMCcxJTAjBgNVBAMMHGlnbGEtb2ZmbGluZS1maXh0dXJlLmludmFsaWQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASHu85q+q7kiHOjr0HkOEa13+eE08VYEyFjocFkgMZ+93UofbfoI1uZ6IVx3xRi0DI/Ohs1a0KGhdRER5LLJnaWo2QwYjAdBgNVHQ4EFgQUQmUxHpBsuuGCCpOGEfNWyLHZTRAwHwYDVR0jBBgwFoAUQmUxHpBsuuGCCpOGEfNWyLHZTRAwDwYDVR0TAQH/BAUwAwEB/zAPBgNVHREECDAGhwTGM2QqMAoGCCqGSM49BAMCA0cAMEQCIBup4GiQrwX3RYji+JOViQTbZn+Qqg6E7ysS10a47eowAiBFLpedvgbyN4C64DY1sEL7Fm2DEb7Ov1tCQ9adnKn91w==";
 private static InetAddress loop()throws Exception{return InetAddress.getByName("127.0.0.1");}
 private static final ThreadLocal<java.util.function.BooleanSupplier> SESSION=new ThreadLocal<>();
 private static void guard(Context c){if(SESSION.get()!=null&&!SESSION.get().getAsBoolean())throw new SecurityException("SHELL_SESSION_ENDED");if(Thread.currentThread().isInterrupted()||c.getSystemService(android.net.ConnectivityManager.class).getActiveNetwork()!=null)throw new SecurityException("OFFLINE_GUARD_CHANGED");}
 private static byte[] ascii(String s){return s.getBytes(StandardCharsets.US_ASCII);}
 private static String line(InputStream i)throws IOException{ByteArrayOutputStream b=new ByteArrayOutputStream();for(int n=0;n<1024;n++){int x=i.read();if(x<0)throw new EOFException();if(x==10)return b.toString("US-ASCII").replace("\r","");b.write(x);}throw new IOException("line limit");}
 private static void send(OutputStream o,String s)throws IOException{o.write(ascii(s));o.flush();}
 private static String random(){byte[] a=new byte[16];new SecureRandom().nextBytes(a);StringBuilder b=new StringBuilder();for(byte x:a)b.append(String.format(Locale.ROOT,"%02x",x&255));return b.toString();}
 private static SSLContext tls()throws Exception{
  java.security.cert.Certificate cert=CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(Base64.getDecoder().decode(CERT)));
  PrivateKey key=KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(KEY)));
  KeyStore ks=KeyStore.getInstance("PKCS12");ks.load(null,null);char[] password="test-only".toCharArray();ks.setKeyEntry("fixture",key,password,new java.security.cert.Certificate[]{cert});
  KeyManagerFactory km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());km.init(ks,password);
  SSLContext ctx=SSLContext.getInstance("TLS");ctx.init(km.getKeyManagers(),null,new SecureRandom());return ctx;
 }
 private static class Stage implements AutoCloseable{
  final int base;final Context context;final AtomicInteger mask=new AtomicInteger(),tcpCount=new AtomicInteger(),errors=new AtomicInteger();
  final AtomicInteger tlsAccepted=new AtomicInteger(),tlsHandshakes=new AtomicInteger(),tlsRequests=new AtomicInteger(),tlsReplies=new AtomicInteger(),tlsErrors=new AtomicInteger();
  final AtomicReference<String> tlsLastError=new AtomicReference<>("none"),tlsVersion=new AtomicReference<>("none");
  final AtomicBoolean closed=new AtomicBoolean();final List<Closeable> sockets=new ArrayList<>();final Set<Socket> peers=ConcurrentHashMap.newKeySet();final java.util.function.BooleanSupplier active=SESSION.get();
  final ExecutorService workers=new ThreadPoolExecutor(12,12,0L,TimeUnit.MILLISECONDS,new ArrayBlockingQueue<Runnable>(32));
  final Map<String,Integer> routes=new LinkedHashMap<>();
  final String challenge=random();volatile String nonce;volatile int clientMask=-1;volatile long doneAt;
  Stage(Context context,int base)throws Exception{this.context=context;this.base=base;try{
   udp(1);tcp(2,false);tcp(3,false);tcp(4,true);udp(5);tcp(5,false);tcp(6,false);
  }catch(Exception e){close();throw e;}}
  void check(){if(closed.get()||(active!=null&&!active.getAsBoolean()))throw new SecurityException("SESSION_ENDED");guard(context);}
  void mark(int bit){mask.getAndUpdate(x->x|bit);}
  void udp(int id)throws Exception{
   DatagramSocket s=new DatagramSocket(new InetSocketAddress(loop(),0));s.setSoTimeout(400);sockets.add(s);routes.put("udp:"+id,s.getLocalPort());
   workers.submit(()->{while(!closed.get()){try{check();DatagramPacket p=new DatagramPacket(new byte[512],512);s.receive(p);if(!p.getAddress().isLoopbackAddress())continue;
    byte[] q=Arrays.copyOf(p.getData(),p.getLength()),r=null;
    if(id==5){r=GatewayComplexPolicy.dns(q);mark(16);}
    else{String v=new String(q,StandardCharsets.US_ASCII);
     if(v.matches("HELLO:[0-9a-f]{32}")){String n=v.substring(6);if(nonce==null)nonce=n;if(n.equals(nonce)){r=ascii("READY:"+nonce+":"+challenge);mark(1);}}
     else if(nonce!=null&&v.startsWith("DONE:"+nonce+":"+challenge+":")){
      String end=v.substring(("DONE:"+nonce+":"+challenge+":").length());
      if(end.matches("[0-9]{1,3}")){int bits=Integer.parseInt(end);if(bits<=(ALL|256)){clientMask=bits;r=ascii("OK:"+nonce+":"+challenge);if(doneAt==0)doneAt=SystemClock.elapsedRealtime();}}
     }
    }
    if(r!=null)s.send(new DatagramPacket(r,r.length,p.getAddress(),p.getPort()));
   }catch(SocketTimeoutException ignored){}catch(Exception e){if(!closed.get())errors.incrementAndGet();}}});
  }
  void tcp(int id,boolean secure)throws Exception{
   ServerSocket s=secure?tls().getServerSocketFactory().createServerSocket():new ServerSocket();
   s.bind(new InetSocketAddress(loop(),0),8);s.setSoTimeout(400);sockets.add(s);routes.put("tcp:"+id,s.getLocalPort());
   workers.submit(()->{while(!closed.get())try{check();Socket peer=s.accept();peer.setSoTimeout(secure?9000:3000);peers.add(peer);if(secure)tlsAccepted.incrementAndGet();
    try{workers.submit(()->{String phase="accept";try(Socket x=peer){if(!x.getInetAddress().isLoopbackAddress())return;check();
     if(secure){phase="handshake";SSLSocket ssl=(SSLSocket)x;ssl.startHandshake();tlsHandshakes.incrementAndGet();String version=ssl.getSession().getProtocol();tlsVersion.set(version.matches("TLSv[0-9.]+")?version:"unknown");}
     phase="request";InputStream in=x.getInputStream();OutputStream out=x.getOutputStream();
     if(id==5){DataInputStream di=new DataInputStream(in);int len=di.readUnsignedShort();if(len>512)throw new IOException("DNS length");byte[] q=new byte[len];di.readFully(q);byte[] r=GatewayComplexPolicy.dns(q);DataOutputStream data=new DataOutputStream(out);data.writeShort(r.length);data.write(r);data.flush();mark(32);return;}
     String n=nonce;if(n==null)return;String request=line(in);
     if(id==2&&request.equals("TCP:"+n)){send(out,"TCP:"+n+"\n");mark(2);if(tcpCount.incrementAndGet()>=4)mark(64);}
     else if((id==3||id==4)&&request.equals("GET /"+n+" HTTP/1.1")){
      for(int k=0;k<20;k++){if(line(in).isEmpty())break;if(k==19)throw new IOException("headers");}
      if(secure)tlsRequests.incrementAndGet();phase="response";
      String body="HTTP:"+n;send(out,"HTTP/1.1 200 OK\r\nContent-Length: "+body.length()+"\r\nConnection: close\r\n\r\n"+body);mark(id==3?4:8);if(secure)tlsReplies.incrementAndGet();phase="close";
     }else if(id==6&&request.equals("SPEED:"+n)){byte[] b=new byte[4096];DataInputStream data=new DataInputStream(in);for(int j=0;j<SIZE/b.length;j++){data.readFully(b);for(int k=0;k<b.length;k++)if(b[k]!=(byte)(k&255))throw new IOException("upload mismatch");}send(out,"UPLOAD_OK\n");for(int k=0;k<b.length;k++)b[k]=(byte)(k&255);for(int k=0;k<SIZE/b.length;k++)out.write(b);out.flush();mark(128);}
    }catch(Exception e){if(!closed.get()){errors.incrementAndGet();if(secure){tlsErrors.incrementAndGet();tlsLastError.set(phase+":"+e.getClass().getSimpleName());}}}finally{peers.remove(peer);}});}catch(RejectedExecutionException e){peers.remove(peer);peer.close();errors.incrementAndGet();}
   }catch(SocketTimeoutException ignored){}catch(Exception e){if(!closed.get())errors.incrementAndGet();}});
  }
  String config(boolean sing)throws Exception{
   JSONArray rules=new JSONArray(),out=new JSONArray();
   if(sing)out.put(new JSONObject().put("type","direct").put("tag","fixture"));
   else out.put(new JSONObject().put("protocol","blackhole").put("tag","block"));
   for(Map.Entry<String,Integer> r:routes.entrySet()){
    String[] a=r.getKey().split(":");int port=base+Integer.parseInt(a[1]);int local=r.getValue();
    if(sing)rules.put(new JSONObject().put("inbound","tun").put("network",a[0]).put("ip_cidr",new JSONArray().put(DEST+"/32")).put("port",new JSONArray().put(port)).put("action","route").put("outbound","fixture").put("override_address","127.0.0.1").put("override_port",local));
    else{String tag="fixture"+a[0]+port;out.put(new JSONObject().put("protocol","freedom").put("tag",tag).put("settings",new JSONObject().put("redirect","127.0.0.1:"+local)));
     rules.put(new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("tun")).put("network",a[0]).put("ip",new JSONArray().put(DEST+"/32")).put("port",Integer.toString(port)).put("outboundTag",tag));}
   }
   if(sing){rules.put(new JSONObject().put("action","reject"));return new JSONObject().put("log",new JSONObject().put("level","warn"))
    .put("inbounds",new JSONArray().put(new JSONObject().put("type","tun").put("tag","tun").put("address",new JSONArray().put("192.0.2.2/24")).put("mtu",1500).put("auto_route",true).put("dns_mode","disabled").put("stack","system")))
    .put("outbounds",out).put("route",new JSONObject().put("rules",rules).put("final","fixture")).toString();}
   return new JSONObject().put("log",new JSONObject().put("loglevel","warning")).put("inbounds",new JSONArray().put(new JSONObject().put("protocol","tun").put("tag","tun").put("settings",new JSONObject().put("name","gatewayqa").put("mtu",1500)))).put("outbounds",out).put("routing",new JSONObject().put("rules",rules)).toString();
  }
  String exchange()throws Exception{
   long deadline=SystemClock.elapsedRealtime()+100000;
   while(SystemClock.elapsedRealtime()<deadline){guard(context);if(doneAt!=0&&SystemClock.elapsedRealtime()-doneAt>=1200)break;SystemClock.sleep(100);}
   return "serverMask="+mask.get()+",clientMask="+clientMask+",tcpConnections="+tcpCount.get()+",socketErrors="+errors.get()+",tlsAccepted="+tlsAccepted.get()+",tlsHandshakes="+tlsHandshakes.get()+",tlsRequests="+tlsRequests.get()+",tlsReplies="+tlsReplies.get()+",tlsErrors="+tlsErrors.get()+",tlsLastError="+tlsLastError.get()+",tlsVersion="+tlsVersion.get();
  }
  boolean passed(){return GatewayComplexPolicy.passed(mask.get(),clientMask);}
  public void close(){closed.set(true);for(Closeable s:sockets)try{s.close();}catch(IOException ignored){}for(Socket p:peers)try{p.close();}catch(IOException ignored){}workers.shutdownNow();try{workers.awaitTermination(4,TimeUnit.SECONDS);}catch(InterruptedException e){Thread.currentThread().interrupt();}}
 }
 // Observe a fixed post-stop marker in the raw TUN. Never write to the FD.
 private static boolean stoppedMarker(Context context,ParcelFileDescriptor fd,int port,String nonce,String challenge)throws Exception{
  if(nonce==null)return false;byte[] b=new byte[4096];StructPollfd poll=new StructPollfd();poll.fd=fd.getFileDescriptor();poll.events=(short)OsConstants.POLLIN;
  byte[] marker=ascii("STOPDONE:"+nonce+":"+challenge);long end=SystemClock.elapsedRealtime()+12000;
  while(SystemClock.elapsedRealtime()<end){guard(context);if(Os.poll(new StructPollfd[]{poll},200)<=0||(poll.revents&OsConstants.POLLIN)==0)continue;int n=Os.read(fd.getFileDescriptor(),b,0,b.length);
   if(n<28||(b[0]>>>4&15)!=4||b[9]!=17||b[16]!=(byte)198||b[17]!=51||b[18]!=100||b[19]!=42)continue;
   int h=(b[0]&15)*4;if(h<20||h>60||n!=h+8+marker.length||((b[2]&255)<<8|(b[3]&255))!=n||((b[h+4]&255)<<8|(b[h+5]&255))!=n-h||((b[h+2]&255)<<8|(b[h+3]&255))!=port||((b[6]&63)!=0||b[7]!=0))continue;
   boolean same=true;for(int k=0;k<marker.length;k++)if(b[h+8+k]!=marker[k])same=false;if(same)return true;
  }return false;
 }
 static String run(Context context,ParcelFileDescriptor fd,java.util.function.BooleanSupplier active)throws Exception{
  SESSION.set(active);try{return runSession(context,fd);}finally{SESSION.remove();}
 }
 private static String runSession(Context context,ParcelFileDescriptor fd)throws Exception{
  if(!GatewayOfflinePolicy.enabled()||fd==null||!fd.getFileDescriptor().valid()||android.os.Process.myUid()<10000)throw new SecurityException("Offline fixture only");
  StringBuilder result=new StringBuilder();boolean all=true,switched=false,firstObserved=false,switchObserved=false;
  for(int i=0;i<2;i++){
   guard(context);boolean sing=i==1;int base=sing?41500:41400;String name=sing?"singBox":"xray";String detail;boolean pass,stop;
   try(Stage stage=new Stage(context,base)){
    try(ParcelFileDescriptor loan=ParcelFileDescriptor.dup(fd.getFileDescriptor())){
     detail=sing?GatewayCoreFixture.singConfigured(context,loan,stage.config(true),stage::exchange,true):GatewayCoreFixture.xrayConfigured(context,loan,stage.config(false),stage::exchange,true);
    }
    pass=stage.passed();stop=stoppedMarker(context,fd,base+8,stage.nonce,stage.challenge);boolean observed=(stage.mask.get()&1)!=0&&stage.clientMask>=0&&(stage.clientMask&1)!=0&&stop;if(i==0)firstObserved=observed;else{switchObserved=firstObserved&&observed;switched=all&&pass&&stop;}
   }catch(Exception e){return "FAIL_CORE_COMPLEX | "+result+name+"Error="+e.getClass().getSimpleName()+" | switchVerified=false";}
   all&=pass&&stop;result.append(name).append("=").append(detail).append(",stoppedMarker=").append(stop).append(",pass=").append(pass).append(" | ");
  }
  return (all?"CORE_COMPLEX_OK":"FAIL_CORE_COMPLEX")+" | "+result+"switchVerified="+switched+" | switchObserved="+switchObserved+" | productionKillSwitch=false";
 }
}
