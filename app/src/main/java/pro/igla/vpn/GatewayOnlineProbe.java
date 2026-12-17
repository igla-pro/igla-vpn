package pro.igla.vpn;
import android.net.Network;
import java.io.*;
import java.net.*;
import javax.net.ssl.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
/** Bounded, explicitly network-bound synthetic probes only. No client traffic. */
final class GatewayOnlineProbe {
 static final int TIMEOUT=4500;
 static final class Result {
  boolean v4,v6,dnsUdp,dnsTcp,v6TcpResponded,v6UdpResponded,v6UdpSent,v6TlsVerified;int httpsBytes;long httpsMs;String ip4="",ip6="",v4Error="none",v6Error="none",udpError="none",tcpError="none",v6Source="unknown";
  String summary(){return "httpsV4="+v4+",httpsV6="+v6+",dnsUdp="+dnsUdp+",dnsTcp="+dnsTcp+",httpsBytes="+httpsBytes+",httpsMs="+httpsMs+",egressV4="+(v4?ip4:"unknown")+",egressV6="+(v6?ip6:"unknown")+",v4Error="+v4Error+",v6Error="+v6Error+",v6Source="+v6Source+",udpError="+udpError+",tcpError="+tcpError+",v6TcpResponded="+v6TcpResponded+",v6TlsVerified="+v6TlsVerified+",v6UdpSent="+v6UdpSent+",v6UdpResponded="+v6UdpResponded;}
 }
 private static Socket connect(Network n,String ip,int port,int timeout)throws Exception{return connect(n,ip,port,timeout,false);}
 private static Socket connect(Network n,String ip,int port,int timeout,boolean explicitV6)throws Exception{
  Socket s=new Socket();String stage="network_bind";try{n.bindSocket(s);if(explicitV6){stage="source_bind";s.bind(new InetSocketAddress(InetAddress.getByName(GatewayOnlineConfig.LOCAL6.split("/")[0]),0));}stage="tcp_connect";s.connect(new InetSocketAddress(InetAddress.getByName(ip),port),timeout);s.setSoTimeout(timeout);return s;}catch(Exception e){s.close();if(explicitV6)throw new IOException(stage+":"+e.getClass().getSimpleName(),e);throw e;}
 }
 private static String line(InputStream in)throws IOException{
  ByteArrayOutputStream b=new ByteArrayOutputStream();for(int i=0;i<4096;i++){int c=in.read();if(c<0)throw new EOFException();if(c==10)return b.toString("US-ASCII").replace("\r","");b.write(c);}throw new IOException("line");
 }
 private static String trace(Network n,String ip,Result r)throws Exception{return trace(n,ip,r,0);}
 private static String trace(Network n,String ip,Result r,long budgetMs)throws Exception{return trace(n,ip,r,budgetMs,GatewayOnlineConfig.HOST,"/cdn-cgi/trace",true);}
 private static int remaining(long deadline)throws SocketTimeoutException{if(deadline==0)return TIMEOUT;long left=deadline-android.os.SystemClock.elapsedRealtime();if(left<=0)throw new SocketTimeoutException("probe deadline");return (int)Math.min(TIMEOUT,left);}
 private static String trace(Network n,String ip,Result r,long budgetMs,String host,String path,boolean traceFormat)throws Exception{
  long start=android.os.SystemClock.elapsedRealtime();long deadline=budgetMs>0?start+budgetMs:0;String stage="connect";boolean ipv6=ip.contains(":");
  try(Socket s=connect(n,ip,443,remaining(deadline),ipv6);SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(s,host,443,true)){
   if(ipv6){r.v6Source=s.getLocalAddress().getHostAddress();r.v6TcpResponded=true;}stage="tls_handshake";tls.setSoTimeout(remaining(deadline));SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");params.setServerNames(java.util.Collections.singletonList(new SNIHostName(host)));tls.setSSLParameters(params);tls.startHandshake();if(ipv6)r.v6TlsVerified=true;
   stage="http_request";OutputStream out=tls.getOutputStream();out.write(("GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));out.flush();
   stage="http_response";InputStream raw=tls.getInputStream();InputStream in=deadline==0?raw:new FilterInputStream(raw){private void limit()throws IOException{long left=deadline-android.os.SystemClock.elapsedRealtime();if(left<=0)throw new SocketTimeoutException("probe deadline");tls.setSoTimeout((int)Math.min(TIMEOUT,left));}@Override public int read()throws IOException{limit();return in.read();}@Override public int read(byte[] b,int o,int l)throws IOException{limit();return in.read(b,o,l);}};if(!line(in).matches("HTTP/1\\.[01] 200(?: .*)?"))throw new IOException("status");
   int len=-1;boolean chunked=false;for(int j=0;j<40;j++){String h=line(in);if(h.isEmpty())break;if(h.toLowerCase(Locale.ROOT).startsWith("content-length:"))len=Integer.parseInt(h.substring(15).trim());if(h.toLowerCase(Locale.ROOT).contains("transfer-encoding: chunked"))chunked=true;if(j==39)throw new IOException("headers");}
   ByteArrayOutputStream b=new ByteArrayOutputStream();byte[] buf=new byte[1024];
   if(chunked){for(int j=0;j<64;j++){int count=Integer.parseInt(line(in).split(";",2)[0].trim(),16);if(count==0)break;if(count<0||b.size()+count>16384)throw new IOException("body limit");while(count>0){int k=in.read(buf,0,Math.min(count,buf.length));if(k<0)throw new EOFException();b.write(buf,0,k);count-=k;}if(!line(in).isEmpty())throw new IOException("chunk end");}}
   else{if(len>16384)throw new IOException("body limit");while(len<0||b.size()<len){int k=in.read(buf,0,len<0?buf.length:Math.min(buf.length,len-b.size()));if(k<0)break;b.write(buf,0,k);if(b.size()>16384)throw new IOException("body limit");}if(len>=0&&b.size()!=len)throw new EOFException();}
   stage="egress_parse";String address=traceFormat?"":b.toString("US-ASCII").trim();if(traceFormat)for(String l:b.toString("US-ASCII").split("\n"))if(l.startsWith("ip="))address=l.substring(3).trim();
   if(!address.matches("[0-9a-fA-F:.]{3,45}"))throw new IOException("missing egress");InetAddress parsed=InetAddress.getByName(address);if(ipv6&&!(parsed instanceof Inet6Address))throw new IOException("ExpectedIPv6Egress");
   r.httpsBytes+=b.size();r.httpsMs+=android.os.SystemClock.elapsedRealtime()-start;return address;
  }catch(Exception e){String reason=stage+":"+e.getClass().getSimpleName();if(stage.equals("connect")&&e.getMessage()!=null&&e.getMessage().matches("(network_bind|source_bind|tcp_connect):[A-Za-z0-9]+"))reason=e.getMessage();throw new IOException(reason+(stage.equals("tls_handshake")?":"+tlsCategory(e):""),e);}
 }
 static String egressV4(Network n)throws Exception{return trace(n,GatewayOnlineConfig.V4,new Result());}
 static String egressV4Bounded(Network n,long budgetMs)throws Exception{return trace(n,GatewayOnlineConfig.V4,new Result(),budgetMs); }
 /** Manual sharing only: every socket and DNS lookup uses the supplied Network. */
 static final class SharingEgress {
  final String provider,ip;
  SharingEgress(String provider,String ip){this.provider=provider;this.ip=ip;}
 }
 static SharingEgress sharingEgress(Network n,long budgetMs,String role,String required)throws Exception{
  long end=android.os.SystemClock.elapsedRealtime()+budgetMs;
  String first="none";
  if(!"ipify".equals(required))try{
   String ip=trace(n,GatewayOnlineConfig.V4,new Result(),"cloudflare".equals(required)?budgetMs:Math.max(1000,budgetMs/2));
   if(!GatewayExternalPolicy.publicV4(ip))throw new IOException("INVALID_IPV4");
   GatewayDiagnostics.note("egress "+role+" cloudflare PASS");return new SharingEgress("cloudflare",ip);
  }catch(Exception e){first=GatewayExternalPolicy.safeFailure(e);GatewayDiagnostics.failure("egress "+role+" cloudflare",e);if("cloudflare".equals(required))throw e;}
  long left=end-android.os.SystemClock.elapsedRealtime();
  if(left<=0)throw new IOException("EGRESS_BUDGET_EXHAUSTED");
  java.util.concurrent.FutureTask<InetAddress[]> dns=new java.util.concurrent.FutureTask<>(()->n.getAllByName("api.ipify.org"));
  Thread resolver=new Thread(dns,"igla-egress-dns");resolver.setDaemon(true);resolver.start();
  try{
   InetAddress[] addresses=dns.get(Math.max(1,Math.min(left,2500)),java.util.concurrent.TimeUnit.MILLISECONDS);
   GatewayDiagnostics.note("egress "+role+" ipify DNS PASS");
   for(InetAddress address:addresses){
    if(!(address instanceof Inet4Address)||!GatewayExternalPolicy.publicV4(address.getHostAddress()))continue;
    left=end-android.os.SystemClock.elapsedRealtime();if(left<=0)break;
    String ip=trace(n,address.getHostAddress(),new Result(),left,"api.ipify.org","/",false);
    if(!GatewayExternalPolicy.publicV4(ip))throw new IOException("INVALID_IPV4");
    GatewayDiagnostics.note("egress "+role+" ipify PASS");return new SharingEgress("ipify",ip);
   }
   throw new IOException("NO_PUBLIC_IPV4");
  }catch(Exception e){GatewayDiagnostics.failure("egress "+role+" ipify first="+first,e);throw e;}
  finally{dns.cancel(true);}
 }
 static byte[] question(){byte[] q={0,0,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1};byte[] id=new byte[2];new SecureRandom().nextBytes(id);q[0]=id[0];q[1]=id[1];return q;}
 static boolean validDns(byte[] q,byte[] r){if(q==null||r==null||r.length<q.length+12||r.length>4096||q[0]!=r[0]||q[1]!=r[1]||(r[2]&128)==0||(r[2]&2)!=0||(r[3]&15)!=0||r[4]!=0||r[5]!=1||((r[6]&255)*256+(r[7]&255))==0)return false;for(int i=12;i<q.length;i++)if(q[i]!=r[i])return false;return true;}
 private static boolean dns(Network n,boolean tcp)throws Exception{
  byte[] q=question(),r;
  if(tcp){try(Socket s=connect(n,GatewayOnlineConfig.V4,53,TIMEOUT)){DataOutputStream out=new DataOutputStream(s.getOutputStream());out.writeShort(q.length);out.write(q);out.flush();DataInputStream in=new DataInputStream(s.getInputStream());int len=in.readUnsignedShort();if(len>4096)return false;r=new byte[len];in.readFully(r);}}
  else{try(DatagramSocket s=new DatagramSocket(null)){n.bindSocket(s);s.connect(InetAddress.getByName(GatewayOnlineConfig.V4),53);s.setSoTimeout(TIMEOUT);s.send(new DatagramPacket(q,q.length));DatagramPacket p=new DatagramPacket(new byte[4096],4096);s.receive(p);r=Arrays.copyOf(p.getData(),p.getLength());}}
  return validDns(q,r);
 }
 static Result run(Network n,java.util.concurrent.Callable<Void> guard)throws Exception{return run(n,guard,false);}
 static Result run(Network n,java.util.concurrent.Callable<Void> guard,boolean ipv4Only)throws Exception{
  Result r=new Result();guard.call();try{r.ip4=trace(n,GatewayOnlineConfig.V4,r);r.v4=true;}catch(Exception e){r.v4Error=safeReason(e);}
  guard.call();try{r.ip6=trace(n,GatewayOnlineConfig.V6,r);r.v6=true;}catch(Exception e){r.v6Error=safeReason(e);}
  if(ipv4Only){guard.call();v6Udp(n,r);}
  guard.call();try{r.dnsUdp=dns(n,false);if(!r.dnsUdp)r.udpError="invalid_reply";}catch(Exception e){r.udpError=safeReason(e);}
  guard.call();try{r.dnsTcp=dns(n,true);if(!r.dnsTcp)r.tcpError="invalid_reply";}catch(Exception e){r.tcpError=safeReason(e);}guard.call();return r;
 }
 private static void v6Udp(Network n,Result r){
  try(DatagramSocket s=new DatagramSocket(null)){
   n.bindSocket(s);s.bind(new InetSocketAddress(InetAddress.getByName(GatewayOnlineConfig.LOCAL6.split("/")[0]),0));s.connect(InetAddress.getByName(GatewayOnlineConfig.V6),53);s.setSoTimeout(1800);
   byte[] q=question();s.send(new DatagramPacket(q,q.length));r.v6UdpSent=true;
   DatagramPacket p=new DatagramPacket(new byte[4096],4096);s.receive(p);r.v6UdpResponded=true;
  }catch(Exception ignored){}
 }
 private static String tlsCategory(Throwable e){
  for(Throwable t=e;t!=null;t=t.getCause()){
   if(t instanceof java.security.cert.CertificateException||t instanceof javax.net.ssl.SSLPeerUnverifiedException)return "CERTIFICATE";
   if(t instanceof java.io.EOFException)return "EOF";
   if(t instanceof java.net.SocketTimeoutException)return "TIMEOUT";
   String m=t.getMessage();if(m!=null){m=m.toLowerCase(java.util.Locale.ROOT);if(m.contains("certificate")||m.contains("trust anchor"))return "CERTIFICATE";if(m.contains("closed")||m.contains("eof")||m.contains("end of stream"))return "CLOSED";if(m.contains("reset"))return "RESET";if(m.contains("alert"))return "TLS_ALERT";}
  }return "OTHER";
 }
 private static String safeReason(Exception e){String m=e.getMessage();return m!=null&&m.matches("[a-z_]+:[A-Za-z0-9]+(?::[A-Z_]+)?")?m:e.getClass().getSimpleName();}
 private static boolean tcpBlocked(Network n,String ip)throws Exception{
  try(Socket s=connect(n,ip,443,1400)){return false;}catch(SocketTimeoutException|ConnectException|NoRouteToHostException expected){return true;}
 }
 private static boolean dnsBlocked(Network n)throws Exception{
  byte[] q=question();
  try(DatagramSocket s=new DatagramSocket(null)){n.bindSocket(s);s.connect(InetAddress.getByName(GatewayOnlineConfig.V4),53);s.setSoTimeout(1400);s.send(new DatagramPacket(q,q.length));s.receive(new DatagramPacket(new byte[4096],4096));return false;}catch(SocketTimeoutException|PortUnreachableException expected){return true;}
 }
 static String stopped(Network n,java.util.concurrent.Callable<Void> guard)throws Exception{
  guard.call();boolean v4=tcpBlocked(n,GatewayOnlineConfig.V4);guard.call();boolean v6=tcpBlocked(n,GatewayOnlineConfig.V6);guard.call();boolean dns=dnsBlocked(n);guard.call();
  return "ONLINE_STOP | isolatedV4Blocked="+v4+" | isolatedV6Blocked="+v6+" | isolatedDnsBlocked="+dns;
 }
 private GatewayOnlineProbe(){}
}
