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
 private final AtomicBoolean cancelled=new AtomicBoolean();private final SecureRandom rng=new SecureRandom();private volatile DatagramSocket current;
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
 void cancel(){cancelled.set(true);DatagramSocket s=current;if(s!=null)s.close();}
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
  try{vpn.bindSocket(s);s.bind(new InetSocketAddress(0));current=s;require();return s;}catch(Exception e){s.close();throw e;}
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
  finally{current=null;}
 }
 String run()throws Exception{
  StringBuilder out=new StringBuilder("igLA VPN ").append(BuildConfig.VERSION_NAME).append(" · ").append(engine).append(" · ").append(profile.protocol.toUpperCase(Locale.ROOT)).append("\n");
  out.append("Маршрут: активный TUN, без прямого fallback\nUDP 443 Vision: ").append(settings.visionUdp443?"включено":"выключено").append("\n");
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
    }catch(java.io.IOException e){require();out.append("Многоточечный тест: ошибка сокета ").append(e.getClass().getSimpleName()).append("\n");}finally{current=null;}
   }
  }
  require();
  out.append("\nОтветы STUN: ").append(successes).append("/").append(attempted).append(attempted==0?" · нет доступных адресов":successes==attempted?" · получены все":" · часть не получена");
  out.append("\nНе тестирует Telegram напрямую, UDP/443 или полную ICE/TURN-сессию. Изменение отображения не определяет тип NAT однозначно. IP и порты отображения в отчёте скрыты.");
  return out.toString();
 }
}
