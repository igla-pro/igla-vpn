package pro.igla.vpn;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.*;

/** Explicitly selected LAN listener. Both protocols use the same TCP port.
 * No DNS or destination connect on the handset; only the private core inlet. */
final class ShareGateway implements AutoCloseable {
 static final int DEFAULT_PORT=10809,MAX_CONNECTIONS=16,MAX_PER_CLIENT=4,MAX_CLIENTS=32;
 static final long RATE=8L*1024*1024; // aggregate payload bytes/sec per client
 final ShareLan lan;final int port;final boolean udpEnabled;final String user="igla",password=UUID.randomUUID().toString().replace("-","");
 private final ShareUpstream upstream;private final BooleanSupplier valid;
 private final Predicate<Socket> localProtect;private final Predicate<DatagramSocket> udpProtect;private final Runnable ended;
 private final ServerSocket server;
 private final ExecutorService workers=Executors.newFixedThreadPool(MAX_CONNECTIONS),pumps=Executors.newFixedThreadPool(MAX_CONNECTIONS);
 private final ScheduledExecutorService monitor=Executors.newSingleThreadScheduledExecutor();
 private final Map<String,Client> clients=new LinkedHashMap<>();
 private final Set<Peer> peers=new HashSet<>();
 private volatile boolean closed;
 private static final class Client {
  final String ip;int active;long rx,tx,next;boolean blocked;
  Client(String ip){this.ip=ip;}
  synchronized long reserve(int n){long now=System.nanoTime();next=Math.max(now,next)+n*1_000_000_000L/RATE;return next;}
  synchronized void add(boolean upload,int n){if(upload)tx+=n;else rx+=n;}
  synchronized String summary(){return ip+" · "+active+" · ↑ "+tx+" B ↓ "+rx+" B"+(blocked?" · заблокирован":"");}
 }
 private static final class Peer {
  final Socket local,remote=new Socket();final Client client;
  final long created=System.nanoTime();volatile boolean ready;private ShareUdp udp;private boolean closed;
  Peer(Socket s,Client c){local=s;client=c;}
  synchronized boolean attach(ShareUdp u){if(closed){u.close();return false;}udp=u;return true;}
  synchronized void close(){closed=true;if(udp!=null)udp.close();try{local.close();}catch(IOException ignored){}try{remote.close();}catch(IOException ignored){}}
 }
 ShareGateway(ShareLan lan,int port,ShareUpstream upstream,BooleanSupplier valid,Predicate<Socket> protect,Predicate<DatagramSocket> udpProtect,boolean udpEnabled,Runnable ended)throws IOException{
  if(port<1024||port>65535||!lan.current()||!valid.getAsBoolean())throw new IOException("LAN or VPN unavailable");
  this.lan=lan;this.port=port;this.upstream=upstream;this.valid=valid;this.localProtect=protect;this.udpProtect=udpProtect;this.udpEnabled=udpEnabled;this.ended=ended;
  try{server=bindListener(lan.address,port);}
  catch(IOException e){workers.shutdownNow();pumps.shutdownNow();monitor.shutdownNow();throw e;}
 }
 static ServerSocket bindListener(InetAddress address,int port)throws IOException{
  ServerSocket listener=new ServerSocket();
  // SO_REUSEADDR allows a new session on the same local port after TCP TIME_WAIT.
  // Never enable SO_REUSEPORT or bind wildcard addresses.
  try{listener.setReuseAddress(true);listener.bind(new InetSocketAddress(address,port),MAX_CONNECTIONS);return listener;}
  catch(IOException e){try{listener.close();}catch(IOException ignored){}throw e;}
 }
 void start(){
  Thread t=new Thread(this::accept,"igla-share-accept");t.start();
  monitor.scheduleWithFixedDelay(()->{if(!usable()||!lan.current()){close();return;}synchronized(this){for(Peer p:peers)if(!p.ready&&System.nanoTime()-p.created>TimeUnit.SECONDS.toNanos(20))p.close();}},1,1,TimeUnit.SECONDS);
 }
 boolean usable(){try{return !closed&&valid.getAsBoolean();}catch(RuntimeException e){return false;}}
 boolean running(){return !closed;}
 synchronized List<String> clientIds(){return new ArrayList<>(clients.keySet());}
 synchronized String status(){
  StringBuilder b=new StringBuilder("Подключений: "+peers.size()+"/"+MAX_CONNECTIONS+"\n");
  for(Client c:clients.values())b.append(c.summary()).append('\n');return b.toString();
 }
 synchronized void revoke(String ip){Client c=clients.get(ip);if(c==null)return;c.blocked=true;for(Peer p:peers)if(p.client==c)p.close();}
 private synchronized Peer admit(Socket s){
  if(!usable()||!lan.contains(s.getInetAddress())||peers.size()>=MAX_CONNECTIONS)return null;
  String ip=s.getInetAddress().getHostAddress();Client c=clients.get(ip);
  if(c==null){if(clients.size()>=MAX_CLIENTS)return null;c=new Client(ip);clients.put(ip,c);}
  if(c.blocked||c.active>=MAX_PER_CLIENT)return null;
  Peer p=new Peer(s,c);peers.add(p);c.active++;return p;
 }
 private synchronized void release(Peer p){if(peers.remove(p))p.client.active--;p.close();}
 private void accept(){
  try{
   while(usable()){
    Socket s=server.accept();Peer p=admit(s);
    if(p==null){s.close();continue;}
    try{workers.execute(()->serve(p));}catch(RejectedExecutionException e){release(p);}
   }
  }catch(IOException ignored){}finally{close();}
 }
 private void serve(Peer p){
  try{
   if(!usable()||!localProtect.test(p.local))return;
   p.local.setSoTimeout(10000);p.local.setTcpNoDelay(true);
   PushbackInputStream in=new PushbackInputStream(p.local.getInputStream(),1);
   OutputStream out=p.local.getOutputStream();int first=ShareProtocol.read(in);in.unread(first);
   boolean socks=first==5;ShareProtocol.Request req=socks?ShareProtocol.socksRequest(in,out,user,password,udpEnabled):null;
   if(req!=null&&req.command==3){serveUdp(p,req,in,out);return;}
   String target=socks?req.target():ShareProtocol.http(in,out,user,password);
   if(!usable())return;
   try{upstream.connect(p.remote,target);}
   catch(IOException e){if(socks)ShareProtocol.reply(out,false,1);else ShareProtocol.write(out,"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");return;}
   if(!usable())return;
   if(socks)ShareProtocol.reply(out,true,0);else ShareProtocol.write(out,"HTTP/1.1 200 Connection Established\r\n\r\n");
   p.ready=true;p.local.setSoTimeout(120000);p.remote.setSoTimeout(120000);
   Future<?> reverse=pumps.submit(()->copy(p,p.remote,p.local,false));
   try{copy(p,p.local,p.remote,true);reverse.get(125,TimeUnit.SECONDS);}
   finally{reverse.cancel(true);}
  }catch(Exception ignored){}finally{release(p);}
 }
 private void serveUdp(Peer p,ShareProtocol.Request req,InputStream in,OutputStream out)throws Exception{
  ShareUdp u;
  try{
   if(!usable())return;
   InetSocketAddress relay=upstream.associate(p.remote);
   u=new ShareUdp(lan,p.local,req,relay,udpProtect);
  }catch(IOException failure){ShareProtocol.reply(out,false,1);return;}
  if(!p.attach(u)||!usable()){u.close();return;}
  ShareProtocol.relayReply(out,lan.address,u.port());p.ready=true;
  p.local.setSoTimeout(100);p.remote.setSoTimeout(100);
  Future<?> transfer=pumps.submit(()->u.pump(this::usable,n->p.client.reserve((int)n),p.client::add));
  try{
   // RFC1928 association ends with either TCP control connection.
   while(usable()&&u.alive()&&!transfer.isDone()){
    try{in.read();break;}catch(SocketTimeoutException ignored){}
    try{p.remote.getInputStream().read();break;}catch(SocketTimeoutException ignored){}
   }
  }finally{u.close();transfer.cancel(true);}
 }
 private void copy(Peer p,Socket src,Socket dst,boolean upload){
  try{
   InputStream in=src.getInputStream();OutputStream out=dst.getOutputStream();byte[] buf=new byte[8192];
   while(usable()&&!src.isClosed()&&!dst.isClosed()){
    int n=in.read(buf);if(n<0){dst.shutdownOutput();return;}if(n==0)continue;
    long until=p.client.reserve(n);
    while(usable()&&System.nanoTime()<until)Thread.sleep(Math.min(100,Math.max(1,(until-System.nanoTime())/1_000_000)));
    if(!usable()||src.isClosed()||dst.isClosed())return;
    out.write(buf,0,n);out.flush();p.client.add(upload,n);
   }
  }catch(Exception e){p.close();}
 }
 @Override public void close(){
  synchronized(this){if(closed)return;closed=true;try{server.close();}catch(IOException ignored){}for(Peer p:peers)p.close();}
  monitor.shutdownNow();workers.shutdownNow();pumps.shutdownNow();ended.run();
 }
}
