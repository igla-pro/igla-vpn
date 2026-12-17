package pro.igla.vpn;
import android.content.Context;
import android.net.*;
import android.os.*;
import java.net.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
/** On-demand, explicitly VPN-bound STUN probes. No physical-network fallback. */
final class UdpCallProbe {
 static final String[] HOSTS={"stun.cloudflare.com","stun.l.google.com"};
 static final int[] PORTS={3478,19302};
 private final ConnectivityManager cm;private final IglaApp app;private final Network vpn;private final Profile profile;private final String engine;
 private final AtomicBoolean cancelled=new AtomicBoolean();private final SecureRandom rng=new SecureRandom();private final Set<DatagramSocket> sockets=ConcurrentHashMap.newKeySet();
 private final Set<Socket> tcpSockets=ConcurrentHashMap.newKeySet();
 private final ConnectionSettings settings;private final RoutingSettings routing;
 UdpCallProbe(Context c)throws Exception{
  app=(IglaApp)c.getApplicationContext();cm=c.getSystemService(ConnectivityManager.class);
  if(app.state!=IglaApp.State.ACTIVE||app.active<0||app.active>=app.profiles.size()||!BuildConfig.SINGLE_APK_TUN)throw new IllegalStateException("Подключите обычный VPN");
  profile=app.profiles.get(app.active);engine=app.activeEngine;vpn=cm.getActiveNetwork();
  SettingsRepository repo=new SettingsRepository(c);settings=repo.connection();routing=repo.routing();
  if(routing.mode!=RoutingSettings.Mode.GLOBAL||routing.blockAds)throw new IllegalStateException("Для сравнения включите глобальную маршрутизацию без фильтров сайтов");
  if(!settings.allowUdp)throw new IllegalStateException("UDP отключён в настройках транспорта");
  if(!valid())throw new IllegalStateException("Не удалось подтвердить активную сеть igLA VPN");
 }
 String engine(){return engine;}Profile profile(){return profile;}
 private boolean valid(){
  if(cancelled.get()||vpn==null||app.state!=IglaApp.State.ACTIVE||!engine.equals(app.activeEngine)||app.active<0||app.active>=app.profiles.size()||app.profiles.get(app.active)!=profile)return false;
  try{
   if(!vpn.equals(cm.getActiveNetwork()))return false;
   NetworkCapabilities caps=cm.getNetworkCapabilities(vpn);
   if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||!GatewayAttachedSession.normalAddress(cm.getLinkProperties(vpn)))return false;
   return Build.VERSION.SDK_INT<31||caps.getOwnerUid()==android.os.Process.myUid();
  }catch(RuntimeException e){return false;}
 }
 private void require()throws java.io.IOException{if(!valid())throw new java.io.IOException("VPN changed or cancelled");}
 void cancel(){cancelled.set(true);for(DatagramSocket s:sockets)s.close();sockets.clear();for(Socket s:tcpSockets)try{s.close();}catch(java.io.IOException ignored){}tcpSockets.clear();}
 private InetAddress[] resolve(String host)throws Exception{
  require();ExecutorService pool=Executors.newSingleThreadExecutor();Future<InetAddress[]> task=pool.submit(()->vpn.getAllByName(host));
  try{InetAddress[] result=task.get(4,TimeUnit.SECONDS);require();return result;}
  finally{task.cancel(true);pool.shutdownNow();}
 }
 private static InetAddress choose(InetAddress[] a,boolean v6){
  if(a!=null)for(InetAddress ip:a)if(v6?ip instanceof Inet6Address:ip instanceof Inet4Address)return ip;return null;
 }
 private DatagramSocket socket()throws Exception{
  require();DatagramSocket s=new DatagramSocket(null);
  try{vpn.bindSocket(s);s.bind(new InetSocketAddress(0));sockets.add(s);require();return s;}catch(Exception e){sockets.remove(s);s.close();throw e;}
 }
 private static final class Sample{
  final StunBinding.Mapping mapping;final long ms;final String reason;
  Sample(StunBinding.Mapping m,long t,String r){mapping=m;ms=t;reason=r;}
  String label(){return mapping==null?reason:"OK "+ms+" мс";}
 }
 private Sample exchange(DatagramSocket s,InetAddress dest,int port)throws Exception{
  require();byte[] id=new byte[12];rng.nextBytes(id);byte[] q=StunBinding.request(id);
  long start=SystemClock.elapsedRealtime();
  s.send(new DatagramPacket(q,q.length,dest,port));
  byte[] buffer=new byte[1024];boolean invalid=false;
  while(SystemClock.elapsedRealtime()-start<1800){
   require();s.setSoTimeout((int)Math.max(1,1800-(SystemClock.elapsedRealtime()-start)));
   DatagramPacket packet=new DatagramPacket(buffer,buffer.length);
   try{s.receive(packet);}catch(SocketTimeoutException timeout){break;}
   require();
   if(!dest.equals(packet.getAddress())||packet.getPort()!=port){invalid=true;continue;}
   StunBinding.Mapping mapped=StunBinding.response(buffer,packet.getLength(),id);
   if(mapped!=null)return new Sample(mapped,SystemClock.elapsedRealtime()-start,"");
   invalid=true;
  }
  require();return new Sample(null,-1,invalid?"невалидный ответ":"тайм-аут");
 }
 private Sample fresh(InetAddress ip,int port)throws Exception{
  try(DatagramSocket s=socket()){return exchange(s,ip,port);}
  catch(java.io.IOException e){require();return new Sample(null,-1,"ошибка сокета "+e.getClass().getSimpleName());}
  finally{sockets.removeIf(DatagramSocket::isClosed);}
 }
 private String parallel(InetAddress dest,int port)throws Exception{
  require();ExecutorService pool=Executors.newFixedThreadPool(4);List<Future<Sample>> tasks=new ArrayList<>();
  try{
   for(int i=0;i<4;i++)tasks.add(pool.submit(()->fresh(dest,port)));
   List<Long> rtts=new ArrayList<>();for(Future<Sample> f:tasks){Sample s=f.get(5,TimeUnit.SECONDS);if(s.mapping!=null)rtts.add(s.ms);}
   require();return UdpDiagnosticPolicy.stats(4,rtts);
  }finally{for(Future<Sample> f:tasks)f.cancel(true);pool.shutdownNow();}
 }
 private String burst(InetAddress dest,int port)throws Exception{
  final int count=8;byte[][] ids=new byte[count][12];long[] starts=new long[count],times=new long[count];Arrays.fill(times,-1);
  try(DatagramSocket s=socket()){
   for(int i=0;i<count;i++)rng.nextBytes(ids[i]);
   long next=SystemClock.elapsedRealtime(),end=next+350+2200;int sent=0,received=0;byte[] b=new byte[1024];
   while(SystemClock.elapsedRealtime()<end){
    require();long now=SystemClock.elapsedRealtime();
    if(sent<count&&now>=next){
     byte[] q=StunBinding.request(ids[sent]);starts[sent]=now;s.send(new DatagramPacket(q,q.length,dest,port));sent++;next=now+50;
    }
    if(received==count)break;
    long wake=sent<count?Math.min(end,next):end;
    s.setSoTimeout((int)Math.max(1,wake-SystemClock.elapsedRealtime()));DatagramPacket packet=new DatagramPacket(b,b.length);
    try{s.receive(packet);}catch(SocketTimeoutException e){continue;}require();
    long arrived=SystemClock.elapsedRealtime();
    if(!dest.equals(packet.getAddress())||port!=packet.getPort())continue;
    for(int i=0;i<sent;i++)if(times[i]<0&&StunBinding.response(b,packet.getLength(),ids[i])!=null){times[i]=arrived-starts[i];received++;break;}
   }
   List<Long> valid=new ArrayList<>();for(long t:times)if(t>=0)valid.add(t);return UdpDiagnosticPolicy.stats(sent,valid);
  }finally{sockets.removeIf(DatagramSocket::isClosed);}
 }
 private String turn443(InetAddress target)throws Exception{
  byte[] id=new byte[12];rng.nextBytes(id);byte[] q=UdpDiagnosticPolicy.turnRequest(id);
  try(DatagramSocket s=socket()){
   long start=SystemClock.elapsedRealtime();s.send(new DatagramPacket(q,q.length,target,443));
   byte[] b=new byte[2048];
   while(SystemClock.elapsedRealtime()-start<2200){
    require();s.setSoTimeout((int)Math.max(1,2200-(SystemClock.elapsedRealtime()-start)));DatagramPacket p=new DatagramPacket(b,b.length);
    try{s.receive(p);}catch(SocketTimeoutException e){break;}require();
    if(!target.equals(p.getAddress())||p.getPort()!=443)continue;int code=UdpDiagnosticPolicy.turnReply(b,p.getLength(),id);
    if(code!=0)return "ответ "+code+" · "+(SystemClock.elapsedRealtime()-start)+" мс"+(code==401?" (ожидаемая авторизация)":code==200?" (неожиданный успех)":" (сервер отклонил запрос)");
   }
   return "нет подтверждённого ответа";
  }finally{sockets.removeIf(DatagramSocket::isClosed);}
 }
 private String quic443(InetAddress target,int size)throws Exception{
  byte[] dcid=new byte[8],scid=new byte[8];rng.nextBytes(dcid);rng.nextBytes(scid);byte[] q=UdpDiagnosticPolicy.quicRequest(dcid,scid,size);
  try(DatagramSocket s=socket()){
   long start=SystemClock.elapsedRealtime();s.send(new DatagramPacket(q,q.length,target,443));byte[] b=new byte[2048];
   while(SystemClock.elapsedRealtime()-start<2200){
    require();s.setSoTimeout((int)Math.max(1,2200-(SystemClock.elapsedRealtime()-start)));DatagramPacket p=new DatagramPacket(b,b.length);
    try{s.receive(p);}catch(SocketTimeoutException e){break;}require();
    if(target.equals(p.getAddress())&&p.getPort()==443&&UdpDiagnosticPolicy.quicReply(b,p.getLength(),dcid,scid))return "VN OK "+(SystemClock.elapsedRealtime()-start)+" мс";
   }
   return "нет VN (сервер может не отвечать)";
  }finally{sockets.removeIf(DatagramSocket::isClosed);}
 }
 private interface Diagnostic {String run()throws Exception;}
 private String measured(Diagnostic test)throws Exception{
  try{return test.run();}catch(Exception failure){require();return "ошибка "+failure.getClass().getSimpleName();}
 }
 private void extended(StringBuilder out,InetAddress[][] addresses)throws Exception{
  boolean v6=settings.ipMode==ConnectionSettings.IpMode.IPV6;
  InetAddress stun=choose(addresses[0],v6);if(stun==null)stun=choose(addresses[1],v6);
  if(stun==null&&settings.ipMode==ConnectionSettings.IpMode.DUAL){v6=true;stun=choose(addresses[0],true);}
  out.append("\nРасширенная диагностика · ").append(v6?"IPv6":"IPv4").append("\n");
  if(stun!=null){final InetAddress endpoint=stun;final int port=endpoint.equals(choose(addresses[0],v6))?PORTS[0]:PORTS[1];
   out.append("4 параллельных новых сокета: ").append(measured(()->parallel(endpoint,port))).append("\n");
   out.append("8 пакетов, интервал 50 мс: ").append(measured(()->burst(endpoint,port))).append("\n");
  }
  InetAddress[] turn=null,quic=null;
  try{turn=resolve("turn.cloudflare.com");}catch(Exception e){require();}
  try{quic=resolve("www.cloudflare.com");}catch(Exception e){require();}
  final InetAddress turnIp=choose(turn,v6),quicIp=choose(quic,v6);
  out.append("TURN UDP/443: ").append(turnIp==null?"нет DNS-адреса":measured(()->turn443(turnIp))).append("\n");
  if(quicIp!=null)for(int size:new int[]{1200,1350,1450}){if(size+(v6?48:28)>settings.mtu){out.append("QUIC UDP/443 ").append(size).append(" Б: пропущен, больше MTU\n");continue;}out.append("QUIC UDP/443 ").append(size).append(" Б: ").append(measured(()->quic443(quicIp,size))).append("\n");}
  else out.append("QUIC UDP/443: нет DNS-адреса\n");
  out.append("TURN: проверка ответа без авторизации, не ретрансляция. QUIC: только Version Negotiation, не TLS-сессия. Потеря ответа не доказывает блокировку порта.\n");
 }
 private String tcpHandshake(String host,InetAddress dest)throws Exception{
  require();long start=SystemClock.elapsedRealtime();String stage="TCP";
  try(Socket raw=new Socket()){
   tcpSockets.add(raw);vpn.bindSocket(raw);require();raw.connect(new InetSocketAddress(dest,443),3500);require();
   long tcp=SystemClock.elapsedRealtime()-start;stage="TLS";raw.setSoTimeout(3500);
   javax.net.ssl.SSLSocketFactory factory=(javax.net.ssl.SSLSocketFactory)javax.net.ssl.SSLSocketFactory.getDefault();
   try(javax.net.ssl.SSLSocket tls=(javax.net.ssl.SSLSocket)factory.createSocket(raw,host,443,true)){
    javax.net.ssl.SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");params.setServerNames(Collections.singletonList(new javax.net.ssl.SNIHostName(host)));tls.setSSLParameters(params);
    require();long t=SystemClock.elapsedRealtime();tls.startHandshake();require();
    return "TCP "+tcp+" мс · TLS "+(SystemClock.elapsedRealtime()-t)+" мс · OK";
   }
  }catch(Exception e){require();return stage+" · "+e.getClass().getSimpleName()+" · "+(SystemClock.elapsedRealtime()-start)+" мс";}
  finally{tcpSockets.removeIf(Socket::isClosed);}
 }
 private void tcpDiagnostics(StringBuilder out)throws Exception{
  out.append("\nTCP / TLS через текущий TUN\n");
  for(String host:new String[]{"www.cloudflare.com","www.google.com"}){
   long start=SystemClock.elapsedRealtime();InetAddress[] ips;
   try{ips=resolve(host);}catch(Exception e){require();out.append(host).append(": DNS ошибка\n");continue;}
   out.append(host).append(" · DNS ").append(SystemClock.elapsedRealtime()-start).append(" мс\n");
   for(boolean v6:new boolean[]{false,true}){
    if(v6&&settings.ipMode==ConnectionSettings.IpMode.IPV4||!v6&&settings.ipMode==ConnectionSettings.IpMode.IPV6)continue;
    InetAddress ip=choose(ips,v6);if(ip==null)continue;
    for(int i=0;i<2;i++)out.append(v6?"IPv6":"IPv4").append(" #").append(i+1).append(": ").append(tcpHandshake(host,ip)).append("\n");
   }
  }
  out.append("TLS: системная проверка сертификата и имени, новые сокеты. Это контрольные HTTPS-узлы, не сигнальные серверы Telegram.\n");
 }
 String run()throws Exception{
  StringBuilder out=new StringBuilder("igLA VPN ").append(BuildConfig.VERSION_NAME).append(" · ").append(engine).append(" · ").append(profile.protocol.toUpperCase(Locale.ROOT)).append("\n");
  out.append("Маршрут: активный TUN, без прямого fallback\nMTU: ").append(settings.mtu).append(" · Sniffing: ").append(settings.sniff).append(" · Mux: ").append(settings.mux).append(" · IP: ").append(settings.ipMode).append("\nUDP 443 Vision: ").append(settings.visionUdp443?"включено":"выключено").append("\n");
  InetAddress[][] addresses=new InetAddress[HOSTS.length][];
  for(int j=0;j<HOSTS.length;j++){try{addresses[j]=resolve(HOSTS[j]);}catch(Exception e){require();out.append(HOSTS[j]).append(": DNS недоступен\n");}}
  int successes=0,attempted=0;
  for(boolean v6:new boolean[]{false,true}){
   if(v6&&settings.ipMode==ConnectionSettings.IpMode.IPV4||!v6&&settings.ipMode==ConnectionSettings.IpMode.IPV6)continue;
   out.append("\n").append(v6?"IPv6":"IPv4").append("\n");
   InetAddress[] target=new InetAddress[HOSTS.length];
   for(int j=0;j<HOSTS.length;j++){
    target[j]=choose(addresses[j],v6);
    if(target[j]==null){out.append(HOSTS[j]).append(": нет адреса нужного семейства\n");continue;}
    Sample first=fresh(target[j],PORTS[j]);Sample second=fresh(target[j],PORTS[j]);
    attempted+=2;successes+=(first.mapping!=null?1:0)+(second.mapping!=null?1:0);
    out.append(HOSTS[j]).append(":").append(PORTS[j]).append(" · новые сокеты: ").append(first.label()).append(" / ").append(second.label()).append("\n");
   }
   if(target[0]!=null&&target[1]!=null){
    try(DatagramSocket s=socket()){
     Sample a=exchange(s,target[0],PORTS[0]),b=exchange(s,target[1],PORTS[1]),again=exchange(s,target[0],PORTS[0]);attempted+=3;successes+=(a.mapping!=null?1:0)+(b.mapping!=null?1:0)+(again.mapping!=null?1:0);
     out.append("Один сокет, разные назначения: ").append(a.label()).append(" / ").append(b.label()).append(" / ").append(again.label()).append("\n");
     if(a.mapping!=null&&b.mapping!=null)out.append("Отображение между назначениями: ").append(a.mapping.same(b.mapping)?"совпадает":a.mapping.sameAddress(b.mapping)?"изменён порт":"изменён адрес").append("\n");
     if(a.mapping!=null&&again.mapping!=null)out.append("Повтор первого назначения: ").append(a.mapping.same(again.mapping)?"совпадает":"изменилось").append("\n");
    }catch(java.io.IOException e){require();out.append("Многоточечный тест: ошибка сокета ").append(e.getClass().getSimpleName()).append("\n");}finally{sockets.removeIf(DatagramSocket::isClosed);}
   }
  }
  require();
  out.append("\nОтветы STUN: ").append(successes).append("/").append(attempted).append(attempted==0?" · нет доступных адресов":successes==attempted?" · получены все":" · часть не получена");
  extended(out,addresses);
  tcpDiagnostics(out);
  out.append("\nНе тестирует Telegram напрямую или полную ICE/TURN-сессию. Изменение отображения не определяет тип NAT однозначно. IP и порты отображения в отчёте скрыты.");
  return out.toString();
 }
}
