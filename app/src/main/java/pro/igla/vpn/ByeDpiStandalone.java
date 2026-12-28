package pro.igla.vpn;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;
import org.json.*;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.function.BooleanSupplier;

/** One TUN, local ByeDPI TCP/SOCKS5 UDP and an explicit independent UDP egress. */
final class ByeDpiStandalone {
    static final class Request {
        final ByeDpiScanner.Strategy strategy;
        final List<String> hosts;
        final String network,engineMode;
        final ByeDpiUdpPolicy udp;
        final Profile udpProfile; // memory only
        final ConnectionMode mode;
        Request(ByeDpiScanner.Strategy strategy,List<String> hosts,String network,ByeDpiUdpPolicy udp,Profile udpProfile,String engineMode){
            this(strategy,hosts,network,udp,udpProfile,engineMode,ConnectionMode.ONLY);
        }
        Request(ByeDpiScanner.Strategy strategy,List<String> hosts,String network,ByeDpiUdpPolicy udp,Profile udpProfile,String engineMode,ConnectionMode mode){
            this.mode=Objects.requireNonNull(mode);
            this.strategy=strategy;this.hosts=Collections.unmodifiableList(new ArrayList<>(hosts));this.network=network;
            this.udp=Objects.requireNonNull(udp);this.udpProfile=udpProfile;this.engineMode=engineMode;
            if(udp==ByeDpiUdpPolicy.VPN&&!mode.localRouted()&&!ByeDpiUdpPolicy.supports(udpProfile))
                throw new IllegalArgumentException("ByeDPI: выберите совместимый VPN-сервер для UDP");
        }
    }
    static Request requested(android.content.Context context,Profile selected,String engineMode){
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(context);
        String network=ScanNetwork.current(context);
        if(network.isEmpty())throw new IllegalArgumentException("Обычная сеть недоступна");
        ConnectionMode mode=ConnectionMode.read(context);
        ByeDpiUdpPolicy policy=ByeDpiUdpPolicy.read(prefs);
        if(mode==ConnectionMode.ONLY&&policy==ByeDpiUdpPolicy.BYEDPI&&!HevTunSession.packaged())
            throw new IllegalArgumentException("Независимый tun2socks отсутствует в APK");
        boolean needDpi=true;
        if(mode.localRouted()){
            SettingsRepository repo=new SettingsRepository(context);
            RoutingSettings routing=ConnectionMode.localRouting(context,repo.routing());
            if(!RoutingPresetEditor.editable(routing.mode))
                throw new IllegalArgumentException("Выберите пользовательский или страновой пресет для работы без VPN");
            if(ConnectionMode.noVpnEnabled(context))
                policy=ByeDpiUdpPolicy.effectiveNoVpn(prefs,repo.connection().allowUdp,mode==ConnectionMode.LOCAL_DPI,!"off".equals(RelaySettings.localMode(context)));
            else if(policy==ByeDpiUdpPolicy.VPN||(mode==ConnectionMode.DIRECT&&policy==ByeDpiUdpPolicy.BYEDPI)||!repo.connection().allowUdp)
                policy=ByeDpiUdpPolicy.BLOCK;
            needDpi=mode==ConnectionMode.LOCAL_DPI&&(routing.usesDefaultByeDpi()||(ByeDpiUdpStrategy.read(prefs)==ByeDpiUdpStrategy.SHARED&&(policy==ByeDpiUdpPolicy.BYEDPI||(repo.connection().allowUdp&&routing.usesDefaultByeDpiUdp()))));
        }
        List<String> domains=needDpi?ByeDpiScanner.hosts(prefs.getString("hosts",ByeDpiScanner.DEFAULT_HOSTS)):Collections.emptyList();
        ByeDpiScanner.Strategy cached=needDpi?ByeDpiCatalog.verified(prefs,network,domains):null;
        if(needDpi&&cached==null&&ProfileCatalog.preset(context,ProfileCatalog.Use.BYEDPI).isEmpty()&&!ByeDpiCatalog.autoSelect(prefs))
            throw new IllegalArgumentException("ByeDPI: сначала проверьте стратегии");
        if(mode.localRouted())return new Request(cached,domains,network,policy,null,engineMode,mode);
        return new Request(cached,domains,network,policy,policy==ByeDpiUdpPolicy.VPN?selected:null,engineMode);
    }
    static String compile(String config,String remoteConfig,boolean xray,ByeDpiUdpPolicy policy)throws JSONException{
        JSONObject root=new JSONObject(config);
        JSONArray out=root.getJSONArray("outbounds");
        if(out.length()!=1)throw new JSONException("ByeDPI: unexpected outbounds");
        JSONObject proxy=out.getJSONObject(0);
        if(!"proxy".equals(proxy.optString("tag"))||!"socks".equals(proxy.optString(xray?"protocol":"type")))
            throw new JSONException("ByeDPI: expected loopback SOCKS");
        if(!"127.0.0.1".equals(xray?proxy.getJSONObject("settings").optString("address"):proxy.optString("server")))
            throw new JSONException("ByeDPI: expected loopback SOCKS");
        if(!xray){
            if(policy==ByeDpiUdpPolicy.BYEDPI)proxy.remove("network"); // SOCKS defaults to TCP + UDP
            else proxy.put("network","tcp");
        }
        JSONArray dnsServers=new JSONArray().put(new JSONObject()
            .put("type","https").put("tag","vpn-dns").put("server","1.1.1.1").put("server_port",443)
            .put("path","/dns-query").put("detour","proxy"));
        if(policy==ByeDpiUdpPolicy.VPN){
            if(remoteConfig==null)throw new JSONException("ByeDPI: UDP VPN missing");
            JSONObject remote=new JSONObject(remoteConfig);
            JSONArray remoteOut=remote.getJSONArray("outbounds");
            JSONArray endpoints=remote.optJSONArray("endpoints");
            boolean endpoint=!xray&&endpoints!=null&&endpoints.length()==1&&remoteOut.length()==0;
            JSONObject hop=endpoint?endpoints.getJSONObject(0):remoteOut.getJSONObject(0);
            if(!"proxy".equals(hop.optString("tag"))||hop.has("detour"))
                throw new JSONException("ByeDPI: invalid UDP VPN outbound");
            hop.put("tag",ByeDpiUdpPolicy.REMOTE);
            if(endpoint)root.put("endpoints",new JSONArray().put(hop));else out.put(hop);
            if(!xray){
                JSONArray remoteDns=remote.getJSONObject("dns").getJSONArray("servers");
                for(int i=0;i<remoteDns.length();i++){
                    JSONObject server=remoteDns.getJSONObject(i);
                    if("bootstrap".equals(server.optString("tag")))dnsServers.put(server);
                }
            }
        }
        policy.appendOutbounds(out,xray);
        if(xray){
            // Xray default DNS outbound handles A/AAAA; other qtypes return empty.
            out.put(new JSONObject().put("protocol","dns").put("tag","vpn-dns"));
            root.put("dns",new JSONObject().put("servers",new JSONArray().put("https://1.1.1.1/dns-query")).put("tag","byedpi-dns"));
            root.put("routing",new JSONObject().put("rules",new JSONArray()
                .put(ByeDpiUdpPolicy.xroute("byedpi-dns","proxy"))
                .put(ByeDpiUdpPolicy.xroute("tun","vpn-dns").put("port","53"))
                .put(policy.rule(true,ByeDpiUdpPolicy.REMOTE))
                .put(ByeDpiUdpPolicy.xroute("tun","proxy").put("network","tcp"))));
        }else{
            root.put("dns",new JSONObject().put("servers",dnsServers).put("final","vpn-dns"));
            root.put("route",new JSONObject().put("auto_detect_interface",true).put("final","proxy")
                .put("rules",new JSONArray()
                    .put(new JSONObject().put("inbound","tun").put("port",53).put("action","hijack-dns"))
                    .put(policy.rule(false,ByeDpiUdpPolicy.REMOTE))
                    .put(new JSONObject().put("action","resolve").put("server","vpn-dns"))));
        }
        return root.toString();
    }
    static long verifyRouted(TunnelService service,List<String> hosts,BooleanSupplier cancelled)throws Exception{
        ConnectivityManager cm=service.getSystemService(ConnectivityManager.class);
        Network n=new TunTraffic(service,cancelled).awaitVpn();
        long sum=0;
        for(String host:hosts){
            check(cm,n,cancelled);
            long start=SystemClock.elapsedRealtime();
            HttpURLConnection c=(HttpURLConnection)n.openConnection(new URL("https://"+host+"/"),Proxy.NO_PROXY);
            c.setConnectTimeout(6000);c.setReadTimeout(6000);c.setInstanceFollowRedirects(false);c.setUseCaches(false);
            c.setRequestProperty("User-Agent","igLA-VPN-Diagnostic");
            try{
                int status=c.getResponseCode();
                if(status<200||status>=400)throw new IOException("ByeDPI: HTTPS-проверка не пройдена");
                check(cm,n,cancelled);
                sum+=Math.max(1,SystemClock.elapsedRealtime()-start);
            }finally{c.disconnect();}
        }
        return sum/hosts.size();
    }
    /** Local TUN readiness: retry each configured host independently. Partial success
     * is explicitly reported; no success is never treated as a verified connection. */
    static final class LocalVerification {
        final long ms;
        final int passed,total;
        final List<String> failures;
        LocalVerification(long ms,int passed,int total,List<String> failures){
            this.ms=ms;this.passed=passed;this.total=total;this.failures=failures;
        }
    }
    static LocalVerification verifyLocalRouted(TunnelService service,List<String> hosts,BooleanSupplier cancelled)throws Exception{
        ConnectivityManager cm=service.getSystemService(ConnectivityManager.class);
        Network n=new TunTraffic(service,cancelled).awaitVpn();
        long sum=0;int passed=0;
        List<String> failures=new ArrayList<>();
        for(String host:hosts){
            for(int attempt=1;attempt<=2;attempt++){
                check(cm,n,cancelled);
                long start=SystemClock.elapsedRealtime();
                HttpURLConnection c=null;
                String phase="HTTPS";
                try{
                    // Resolve using the actual TUN and selected DNS, not the physical network.
                    phase="DNS";n.getAllByName(host);check(cm,n,cancelled);
                    phase="TCP/TLS/HTTPS";
                    c=(HttpURLConnection)n.openConnection(new URL("https://"+host+"/"),Proxy.NO_PROXY);
                    c.setConnectTimeout(7000);c.setReadTimeout(7000);c.setInstanceFollowRedirects(false);c.setUseCaches(false);
                    c.setRequestProperty("User-Agent","igLA-VPN-Diagnostic");
                    int status=c.getResponseCode();
                    if(status<200||status>=400)throw new IOException("HTTP "+status);
                    check(cm,n,cancelled);
                    passed++;sum+=Math.max(1,SystemClock.elapsedRealtime()-start);break;
                }catch(IOException failure){
                    check(cm,n,cancelled);
                    String kind=failure instanceof UnknownHostException?"DNS":failure instanceof javax.net.ssl.SSLException?"TLS":
                        failure instanceof SocketTimeoutException?"тайм-аут":failure.getClass().getSimpleName();
                    String message=failure.getMessage();
                    if(message!=null&&message.toLowerCase(Locale.ROOT).contains("reset"))kind+=" · Connection reset";
                    failures.add(host+" · попытка "+attempt+" · "+phase+" · "+kind);
                }finally{if(c!=null)c.disconnect();}
            }
        }
        return new LocalVerification(passed==0?-1:sum/passed,passed,hosts.size(),failures);
    }
    /** Real STUN round trip through the Android VPN Network, not DNS or TCP.
     * A failure is evidence only for this STUN endpoint, not every UDP protocol. */
    static long verifyRoutedUdp(TunnelService service,BooleanSupplier cancelled)throws Exception{
        ConnectivityManager cm=service.getSystemService(ConnectivityManager.class);
        Network n=new TunTraffic(service,cancelled).awaitVpn();
        check(cm,n,cancelled);
        InetAddress[] addresses=n.getAllByName("stun.l.google.com");
        IOException last=null;
        int attempts=0;
        for(InetAddress address:addresses){
            if(!(address instanceof Inet4Address)||attempts++>=2)continue;
            check(cm,n,cancelled);
            // STUN Binding Request: no credentials, random 96-bit transaction ID.
            byte[] request=new byte[20], transaction=new byte[12];
            new java.security.SecureRandom().nextBytes(transaction);
            request[1]=1;request[4]=0x21;request[5]=0x12;request[6]=(byte)0xa4;request[7]=0x42;
            System.arraycopy(transaction,0,request,8,transaction.length);
            long start=SystemClock.elapsedRealtime();
            try(DatagramSocket socket=new DatagramSocket(null)){
                n.bindSocket(socket);
                socket.connect(address,19302);
                socket.setSoTimeout(2500);
                socket.send(new DatagramPacket(request,request.length));
                byte[] reply=new byte[1500];
                DatagramPacket packet=new DatagramPacket(reply,reply.length);
                socket.receive(packet);
                int length=packet.getLength();
                if(length<20||reply[0]!=1||reply[1]!=1||reply[4]!=0x21||reply[5]!=0x12||
                    reply[6]!=(byte)0xa4||reply[7]!=0x42||
                    !Arrays.equals(transaction,Arrays.copyOfRange(reply,8,20))||
                    (((reply[2]&255)<<8)|(reply[3]&255))!=length-20||
                    (length-20)%4!=0)throw new IOException("ByeDPI UDP: некорректный STUN-ответ");
                check(cm,n,cancelled);
                return Math.max(1,SystemClock.elapsedRealtime()-start);
            }catch(IOException failure){last=failure;}
        }
        throw new IOException("ByeDPI UDP: STUN не подтверждён",last);
    }
    private static void check(ConnectivityManager cm,Network n,BooleanSupplier cancelled)throws IOException{
        NetworkCapabilities caps=cm.getNetworkCapabilities(n);
        if(cancelled.getAsBoolean()||!n.equals(cm.getActiveNetwork())||caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("ByeDPI: сеть VPN изменилась");
    }
}


