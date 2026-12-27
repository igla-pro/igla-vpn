package pro.igla.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.util.Locale;
import java.util.function.BooleanSupplier;

/** Real app-UID traffic, explicitly bound to the current VPN network. No direct fallback. */
final class TunTraffic {
    private static final String SPEED_URL = "https://fsn1-speed.hetzner.com/100MB.bin";
    static final int AUTO_BYTES = 256 * 1024;
    static final int MANUAL_BYTES = 1024 * 1024;
    private final ConnectivityManager cm;
    private final Context context;
    private final BooleanSupplier cancelled;

    TunTraffic(Context context, BooleanSupplier cancelled) {
        this.context=context;
        cm = context.getSystemService(ConnectivityManager.class);
        this.cancelled = cancelled;
    }

    private Network vpn() throws IOException {
        Network active = cm.getActiveNetwork();
        NetworkCapabilities caps = active == null ? null : cm.getNetworkCapabilities(active);
        if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("TUN default network unavailable");
        return active;
    }

    Network awaitVpn() throws Exception {
        long end = SystemClock.elapsedRealtime() + 5000;
        do {
            if (cancelled.getAsBoolean()) throw new IOException("cancelled");
            try { return vpn(); }
            catch (IOException unavailable) {
                if (SystemClock.elapsedRealtime() >= end) throw unavailable;
                Thread.sleep(150);
            }
        } while (true);
    }

    private void check(Network expected) throws IOException {
        if (cancelled.getAsBoolean()) throw new IOException("cancelled");
        if (!expected.equals(vpn())) throw new IOException("TUN network changed");
    }

    /** Two transaction-matched STUN replies, using only the app's VPN network. */
    boolean verifyStun(String endpoint,Network expected)throws IOException{
        String[] pair=RoutingSettings.normalize(RoutingSettings.Kind.IP_PORT,endpoint).split(":");
        java.net.InetAddress ip=java.net.InetAddress.getByName(pair[0]);
        int port=Integer.parseInt(pair[1]);boolean success=true;
        for(int i=0;i<2;i++){
            check(expected);
            byte[] request=new byte[20];request[1]=1;request[4]=0x21;request[5]=0x12;
            request[6]=(byte)0xa4;request[7]=0x42;
            byte[] tx=new byte[12];new java.security.SecureRandom().nextBytes(tx);
            System.arraycopy(tx,0,request,8,12);
            try(java.net.DatagramSocket socket=new java.net.DatagramSocket(null)){
                expected.bindSocket(socket);socket.connect(ip,port);socket.setSoTimeout(2000);check(expected);
                socket.send(new java.net.DatagramPacket(request,request.length));
                byte[] reply=new byte[2048];java.net.DatagramPacket response=new java.net.DatagramPacket(reply,reply.length);
                socket.receive(response);int n=response.getLength();
                if(n<20||reply[0]!=1||reply[1]!=1||
                    !java.util.Arrays.equals(java.util.Arrays.copyOfRange(request,4,20),java.util.Arrays.copyOfRange(reply,4,20))||
                    (((reply[2]&255)<<8)|(reply[3]&255))!=n-20||(n-20)%4!=0)success=false;
            }catch(IOException failure){check(expected);success=false;}
            check(expected);
        }
        return success;
    }

    private HttpURLConnection connection(Network network, String url) throws IOException {
        check(network);
        HttpURLConnection c = (HttpURLConnection) network.openConnection(new URL(url), Proxy.NO_PROXY);
        // Keep the post-connect gate compatible with the 6 s per-target
        // preflight budget; the lifecycle can cancel routed requests separately.
        c.setConnectTimeout(6000);
        c.setReadTimeout(6000);
        c.setUseCaches(false);
        c.setInstanceFollowRedirects(false);
        c.setRequestProperty("Accept-Encoding", "identity");
        c.setRequestProperty("Connection", "close");
        return c;
    }

    private volatile String probeTrace="";
    String probeTrace(){return probeTrace;}
    Checks.Result verify() {
        probeTrace="";
        Checks.Result domain=Checks.run(url -> {
            long waitStarted=SystemClock.elapsedRealtime();
            Network n = awaitVpn();
            long start = SystemClock.elapsedRealtime();
            String target=url.contains("cloudflare")?"Cloudflare":url.contains("gstatic")?"Gstatic":"Google";
            long headers=-1;
            boolean fixture=BuildConfig.SINGLE_APK_TUN && BuildConfig.QA_PROXY_FIXTURE;
            HttpURLConnection c = connection(n, fixture?"https://198.51.100.42/check":url);
            try {
                if(fixture) ((javax.net.ssl.HttpsURLConnection)c).setSSLSocketFactory(qaTls());
                int code=c.getResponseCode();
                headers=SystemClock.elapsedRealtime()-start;
                if (fixture ? code!=200 : !Checks.validProbeStatus(url,code)) throw new IOException("invalid status");
                // Only the explicit generate_204 endpoint is expected to have no body.
                if(code!=204) try (InputStream in = c.getInputStream()) {
                    if (in.read() < 0) throw new IOException("empty response");
                }
                check(n);
                long ms=Math.max(1,SystemClock.elapsedRealtime()-start);
                probeTrace+=target+" · VPN ready "+(start-waitStarted)+" мс · DNS/TCP/TLS/HTTP headers "+headers+" мс · HTTPS "+ms+" мс\n";
                return ms;
            } catch(Exception failure){
                probeTrace+=target+" · VPN ready "+(start-waitStarted)+" мс · "
                    +Checks.reason(failure)+" · "+(SystemClock.elapsedRealtime()-start)+" мс\n";
                throw failure;
            } finally { c.disconnect(); }
        }, cancelled);
        if(domain.ms>=0 || cancelled.getAsBoolean() || !BuildConfig.SINGLE_APK_TUN || BuildConfig.QA_PROXY_FIXTURE)
            return domain;
        // Numeric-IP TLS is diagnostic only. A success must never hide a DNS
        // failure or mark the VPN as working when domain HTTPS failed.
        String note;
        try {
            Network n=awaitVpn();
            HttpURLConnection c=connection(n,"https://1.1.1.1/cdn-cgi/trace");
            try {
                if(c.getResponseCode()!=200) throw new IOException("invalid status");
                try(InputStream in=c.getInputStream()) {
                    if(in.read()<0) throw new IOException("empty response");
                }
                check(n);
                note="TUN: HTTPS по IP работает, доменные HTTPS-запросы не прошли";
            } finally { c.disconnect(); }
        } catch(Exception e) {
            note="TUN: HTTPS по IP также не прошёл · "+Checks.reason(e);
        }
        return new Checks.Result(-1,domain.errors+"\n"+note,domain.valid);
    }

    // Separate optional probe: two requests with keep-alive on the same VPN
    // network. Connection identity is checked rather than assuming reuse.
    // This never supplies the connection gate or the displayed ping.
    String latencyPair() throws Exception {
        Network n=awaitVpn();
        check(n);
        String url="https://www.gstatic.com/generate_204";
        java.util.concurrent.atomic.AtomicReference<okhttp3.Connection> previous=new java.util.concurrent.atomic.AtomicReference<>();
        StringBuilder report=new StringBuilder();
        okhttp3.ConnectionPool pool=new okhttp3.ConnectionPool();
        okhttp3.OkHttpClient client=new okhttp3.OkHttpClient.Builder()
            .socketFactory(n.getSocketFactory()).dns(host->java.util.Arrays.asList(n.getAllByName(host)))
            .proxy(Proxy.NO_PROXY).connectionPool(pool).retryOnConnectionFailure(false)
            .followRedirects(false).followSslRedirects(false)
            .connectTimeout(2500,java.util.concurrent.TimeUnit.MILLISECONDS)
            .readTimeout(2500,java.util.concurrent.TimeUnit.MILLISECONDS)
            .callTimeout(3000,java.util.concurrent.TimeUnit.MILLISECONDS)
            .eventListenerFactory(call->new okhttp3.EventListener(){
                long start,tcp,tls,dns,dnsMs=-1,tcpMs=-1,tlsMs=-1;boolean reused;
                long ms(long from){return (System.nanoTime()-from)/1000000;}
                @Override public void callStart(okhttp3.Call c){start=System.nanoTime();}
                @Override public void dnsStart(okhttp3.Call c,String host){dns=System.nanoTime();}
                @Override public void dnsEnd(okhttp3.Call c,String host,java.util.List<java.net.InetAddress> addresses){dnsMs=ms(dns);}
                @Override public void connectStart(okhttp3.Call c,java.net.InetSocketAddress a,Proxy p){tcp=System.nanoTime();}
                @Override public void secureConnectStart(okhttp3.Call c){tcpMs=ms(tcp);tls=System.nanoTime();}
                @Override public void secureConnectEnd(okhttp3.Call c,okhttp3.Handshake h){tlsMs=ms(tls);}
                @Override public void connectionAcquired(okhttp3.Call c,okhttp3.Connection connection){reused=previous.getAndSet(connection)==connection;}
                @Override public void callEnd(okhttp3.Call c){report.append("HTTPS ").append(ms(start)).append(" мс · DNS ").append(phase(dnsMs)).append(" · TCP (TUN) ").append(phase(tcpMs)).append(" · TLS сайта ").append(phase(tlsMs)).append(" · соединение: ").append(reused?"повторное":"новое").append("\n");}
            }).build();
        try{
            for(int i=0;i<2;i++){
                check(n);
                okhttp3.Call call=client.newCall(new okhttp3.Request.Builder().url(url).header("Cache-Control","no-cache").build());
                try(okhttp3.Response response=call.execute()){
                    if(response.code()!=204)throw new IOException("invalid status");
                }
                check(n);
            }
            return report.toString();
        }catch(IOException failure){
            if(cancelled.getAsBoolean())throw failure;
            return report.append("Продолжение: ").append(Checks.reason(failure)).toString();
        }finally{pool.evictAll();}
    }
    private static String phase(long ms){return ms<0?"—":ms+" мс";}

    double download(int bytes) throws Exception {
        if(BuildConfig.SINGLE_APK_TUN && BuildConfig.QA_PROXY_FIXTURE)
            return pro.igla.tunspeed.TunDownload.download(context,bytes,cancelled,new String[]{"https://198.51.100.42/100MB.bin"},qaTls());
        return pro.igla.tunspeed.TunDownload.download(context,bytes,cancelled);
    }

    double downloadBatch(int bytes) throws Exception {return downloadBatch(bytes,n->{});}
    double downloadBatch(int bytes,java.util.function.LongConsumer payload) throws Exception {
        return downloadBatch(bytes,payload,pro.igla.tunspeed.SpeedProbePolicy.BATCH_TARGET_MS);
    }
    double downloadBatch(int bytes,java.util.function.LongConsumer payload,long attemptMs) throws Exception {
        if(BuildConfig.SINGLE_APK_TUN && BuildConfig.QA_PROXY_FIXTURE)
            return pro.igla.tunspeed.TunDownload.downloadBatch(context,bytes,cancelled,
                    new String[]{"https://198.51.100.42/100MB.bin"},qaTls(),payload,attemptMs);
        return pro.igla.tunspeed.TunDownload.downloadBatch(context,bytes,cancelled,payload,attemptMs);
    }

    private javax.net.ssl.SSLSocketFactory qaTls() throws Exception {
            java.security.KeyStore ks=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
            ks.load(null,null);
            try(InputStream in=context.getAssets().open("qa-tun.crt")) {
                ks.setCertificateEntry("fixture",java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in));
            }
            javax.net.ssl.TrustManagerFactory tm=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
            tm.init(ks);
            javax.net.ssl.SSLContext ssl=javax.net.ssl.SSLContext.getInstance("TLS");
            ssl.init(null,tm.getTrustManagers(),null);
            return ssl.getSocketFactory();
    }

    static double mbps(long bytes, long millis) {
        if (bytes <= 0 || millis <= 0) throw new IllegalArgumentException("invalid sample");
        return bytes * 8.0 / millis / 1000.0;
    }

    static String speedLabel(double mbps) {
        return String.format(Locale.ROOT, "%.2f Мбит/с", mbps);
    }
}
