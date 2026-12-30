package pro.igla.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.IDN;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;

/** Local, on-demand evidence from the running core and the app's VPN network. */
final class DnsDiagnostics {
    private DnsDiagnostics() {}

    static final class Snapshot {
        final String report;
        final int queryType;
        Snapshot(String report, int queryType) {
            this.report=report;
            this.queryType=queryType;
        }
    }

    // Keep only DNS-related sections, never the whole proxy configuration.
    static Snapshot capture(String config, boolean xray, DnsSettings settings) {
        String header=(xray?"Xray":"sing-box")+" · DNS-конфигурация запуска ядра"
            +"\nVPN: "+settings.vpnSource.label+" · Direct: "+settings.directSource.label
            +" · ByeDPI: "+settings.byeDpiSource.label
            +"\nIP: "+settings.strategy+" · FakeDNS: "+(settings.fake?"вкл.":"выкл.");
        int type=settings.strategy==DnsSettings.Strategy.IPV6?28:1;
        try {
            JSONObject root=new JSONObject(config);
            JSONObject dns=root.optJSONObject("dns");
            JSONObject view=new JSONObject();
            if(dns!=null)view.put("dns",dns);
            JSONArray routes=new JSONArray();
            JSONObject routing=root.optJSONObject(xray?"routing":"route");
            JSONArray rules=routing==null?null:routing.optJSONArray("rules");
            if(xray){
                Set<String> tags=new HashSet<>();
                JSONArray servers=dns==null?null:dns.optJSONArray("servers");
                if(servers!=null)for(int i=0;i<servers.length();i++){
                    JSONObject server=servers.optJSONObject(i);
                    if(server!=null&&!server.optString("tag").isEmpty())tags.add(server.optString("tag"));
                }
                Set<String> dnsOut=new HashSet<>();
                JSONArray outbounds=root.optJSONArray("outbounds"), relevant=new JSONArray();
                if(outbounds!=null)for(int i=0;i<outbounds.length();i++){
                    JSONObject outbound=outbounds.optJSONObject(i);
                    if(outbound!=null&&("dns".equals(outbound.optString("protocol"))||
                        outbound.optString("tag").startsWith("dns-dot-"))){
                        dnsOut.add(outbound.optString("tag"));relevant.put(outbound);
                    }
                }
                if(relevant.length()>0)view.put("dnsOutbounds",relevant);
                if(rules!=null)for(int i=0;i<rules.length();i++){
                    JSONObject rule=rules.optJSONObject(i);
                    if(rule==null)continue;
                    boolean match=dnsOut.contains(rule.optString("outboundTag"));
                    JSONArray inbound=rule.optJSONArray("inboundTag");
                    if(inbound!=null)for(int k=0;k<inbound.length();k++)match|=tags.contains(inbound.optString(k));
                    if(match)routes.put(rule);
                }
            }else if(rules!=null){
                for(int i=0;i<rules.length();i++){
                    JSONObject rule=rules.optJSONObject(i);
                    if(rule!=null&&"hijack-dns".equals(rule.optString("action")))routes.put(rule);
                }
            }
            if(routes.length()>0)view.put("dnsRouting",routes);
            return new Snapshot(header+"\n\n"+(dns==null?"Раздел dns отсутствует.\n":"")+view.toString(2),type);
        }catch(Exception e){
            return new Snapshot(header+"\nНе удалось извлечь DNS-конфигурацию: "+e.getClass().getSimpleName(),type);
        }
    }

    static String domain(String input) {
        String value=input.trim();
        if(value.endsWith("."))value=value.substring(0,value.length()-1);
        value=IDN.toASCII(value,IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        // Leave room for the unique label in the uncached probe.
        if(value.length()>220||!value.contains("."))throw new IllegalArgumentException("Введите домен, например example.org");
        for(String label:value.split("\\.",-1))
            if(label.isEmpty()||label.length()>63)throw new IllegalArgumentException("Некорректный домен");
        return value;
    }

    static String probe(Context context, Snapshot snapshot, String domain, BooleanSupplier cancelled) {
        ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
        Network network=cm==null?null:cm.getActiveNetwork();
        StringBuilder result=new StringBuilder();
        try {
            check(cm,network,cancelled);
            LinkProperties links=cm.getLinkProperties(network);
            if(links==null||links.getDnsServers().isEmpty())
                throw new IOException("Android не сообщил DNS активной VPN-сети");
            result.append("DNS в Android TUN: ");
            for(InetAddress ip:links.getDnsServers())result.append(ip.getHostAddress()).append("  ");
            result.append("\nПрямой DNS-пакет (UDP/53), без системного кэша и без обхода TUN.\n");
            InetAddress target=links.getDnsServers().get(0);
            result.append("Проверяем первый адрес: ").append(target.getHostAddress()).append("\n");
            String fresh="igla-"+UUID.randomUUID().toString().replace("-","").substring(0,16)+"."+domain;
            result.append(query(cm,network,target,domain,snapshot.queryType,cancelled)).append("\n");
            result.append(query(cm,network,target,fresh,snapshot.queryType,cancelled)).append("\n");
            check(cm,network,cancelled);
            result.append("\nУникальный поддомен: NXDOMAIN допустим. Ответ подтверждает DNS через TUN, но не личность внешнего резолвера и не его фактический выход. Для точных доменных правил учитывайте результат основного домена.");
        }catch(Exception e){
            if(cancelled.getAsBoolean())return "Проверка отменена: сеанс изменился.";
            result.append("\nПроверка недоступна: ").append(e instanceof IOException?e.getMessage():e.getClass().getSimpleName());
        }
        return result.toString();
    }

    private static void check(ConnectivityManager cm, Network network, BooleanSupplier cancelled)throws IOException {
        if(cancelled.getAsBoolean())throw new IOException("Сеанс изменился");
        NetworkCapabilities caps=network==null||cm==null?null:cm.getNetworkCapabilities(network);
        if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||!network.equals(cm.getActiveNetwork()))
            throw new IOException("Активная VPN-сеть недоступна или изменилась");
    }

    private static int u16(byte[] bytes,int offset){
        return ((bytes[offset]&255)<<8)|(bytes[offset+1]&255);
    }

    private static String query(ConnectivityManager cm,Network network,InetAddress target,String name,int type,
                                BooleanSupplier cancelled)throws IOException {
        check(cm,network,cancelled);
        ByteArrayOutputStream buffer=new ByteArrayOutputStream();
        DataOutputStream out=new DataOutputStream(buffer);
        int id=new java.security.SecureRandom().nextInt(65536);
        out.writeShort(id);out.writeShort(0x0100);out.writeShort(1);
        out.writeShort(0);out.writeShort(0);out.writeShort(0);
        for(String label:name.split("\\.")){
            byte[] bytes=label.getBytes(StandardCharsets.US_ASCII);
            out.writeByte(bytes.length);out.write(bytes);
        }
        out.writeByte(0);out.writeShort(type);out.writeShort(1);
        byte[] request=buffer.toByteArray();
        long start=SystemClock.elapsedRealtime();
        String status;
        try(DatagramSocket socket=new DatagramSocket(null)){
            // Explicitly bind to VPN: do not protect() or use underlying network.
            network.bindSocket(socket);
            socket.connect(target,53);socket.setSoTimeout(3500);
            check(cm,network,cancelled);
            socket.send(new DatagramPacket(request,request.length));
            byte[] bytes=new byte[4096];
            DatagramPacket response=new DatagramPacket(bytes,bytes.length);
            socket.receive(response);
            int length=response.getLength();
            if(length<request.length||u16(bytes,0)!=id||(bytes[2]&0x80)==0||u16(bytes,4)!=1
                ||!java.util.Arrays.equals(java.util.Arrays.copyOfRange(request,12,request.length),
                                            java.util.Arrays.copyOfRange(bytes,12,request.length))){
                status="Некорректный DNS-ответ";
            }else{
                int rcode=bytes[3]&15;
                String code=rcode==0?"NOERROR":rcode==3?"NXDOMAIN":rcode==2?"SERVFAIL":rcode==5?"REFUSED":"RCODE "+rcode;
                status=code+" · ответов: "+u16(bytes,6)+((bytes[2]&2)!=0?" · усечён (TC)":"");
            }
        }catch(SocketTimeoutException e){status="Таймаут";}
        catch(IOException e){status="Ошибка UDP/DNS: "+e.getClass().getSimpleName();}
        check(cm,network,cancelled);
        return name+" · "+(type==28?"AAAA":"A")+" · "+status+" · "+(SystemClock.elapsedRealtime()-start)+" мс";
    }
}
