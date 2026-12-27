package pro.igla.vpn;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import okhttp3.Call;
import okhttp3.Credentials;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.json.*;

/** Authenticated per-session loopback HTTP CONNECT inlet. All measured bytes
 * travel through the active Xray outbound. Never use a direct connection or
 * a process-wide Authenticator. Let OkHttp handle TLS, SNI and HTTP framing. */
final class XrayScanProxy implements AutoCloseable {
    private static final String HOST = "fsn1-speed.hetzner.com";
    private static final String[] SPEED_HOSTS = {HOST,"nbg1-speed.hetzner.com","hel1-speed.hetzner.com"};
    private static final long SPEED_BUDGET_MS = 15000;
    private static final String SPEED_OUTBOUND = "scan-resolved";
    private final int port;
    private final String user=UUID.randomUUID().toString();
    private final String pass=UUID.randomUUID().toString();
    private final OkHttpClient client;
    private final OkHttpClient speedClient;
    private final boolean qaFixture;
    private Call activeCall;
    private boolean closed;
    private volatile String probePhase="local-connect",probeTrace="";
    private volatile long probeConnectMs=-1,probeTlsMs=-1,probeHeadersMs=-1;
    String preflightTrace(){return probeTrace;}
    private String probeTimes(long start){
        return " · CONNECT/VPN "+duration(probeConnectMs)+" · TLS сайта "+duration(probeTlsMs)
            +" · заголовки от начала "+duration(probeHeadersMs)+" · HTTPS "+duration(Math.max(1,(System.nanoTime()-start)/1_000_000L));
    }
    private static String duration(long ms){return ms<0?"—":ms+" мс";}

    XrayScanProxy() throws IOException { this(null); }
    XrayScanProxy(android.content.Context context) throws IOException {
        qaFixture=BuildConfig.QA_PROXY_FIXTURE && context!=null;
        try(ServerSocket socket=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))) {
            port=socket.getLocalPort();
        }
        client=new OkHttpClient.Builder()
                .proxy(new Proxy(Proxy.Type.HTTP,new InetSocketAddress("127.0.0.1",port)))
                .proxyAuthenticator((route,response)-> {
                    if(response.request().header("Proxy-Authorization")!=null) return null;
                    return response.request().newBuilder()
                        .header("Proxy-Authorization",Credentials.basic(user,pass)).build();
                })
                .followRedirects(false).followSslRedirects(false)
                .retryOnConnectionFailure(false)
                .eventListenerFactory(call -> new okhttp3.EventListener() {
                    private String phase="local-connect";
                    private long started,tlsStarted;
                    private long elapsed(long time){return Math.max(0,(System.nanoTime()-time)/1_000_000L);}
                    private void mark(String next){phase=next;probePhase=next;}
                    @Override public void callStart(Call c){started=System.nanoTime();}
                    @Override public void connectStart(Call c,InetSocketAddress address,Proxy proxy){mark("local-connect");}
                    @Override public void secureConnectStart(Call c) {
                        probeConnectMs=elapsed(started);tlsStarted=System.nanoTime();mark("destination-tls");
                    }
                    @Override public void secureConnectEnd(Call c, okhttp3.Handshake h) {
                        probeTlsMs=elapsed(tlsStarted);mark("destination-http");
                    }
                    @Override public void responseHeadersEnd(Call c,Response response){probeHeadersMs=elapsed(started);}
                    @Override public void responseHeadersStart(Call c) { mark("destination-headers"); }
                    @Override public void responseBodyStart(Call c) { mark("destination-body"); }
                    @Override public void callFailed(Call c,IOException failure) {
                        android.util.Log.i("IglaSpeed","Xray phase="+phase+" error="+failure.getClass().getSimpleName());
                    }
                })
                .connectTimeout(8,TimeUnit.SECONDS)
                .readTimeout(8,TimeUnit.SECONDS)
                .writeTimeout(8,TimeUnit.SECONDS)
                .callTimeout(15,TimeUnit.SECONDS)
                .build();
        if(qaFixture) {
            try {
                java.security.KeyStore ks=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
                ks.load(null,null);
                try(InputStream in=context.getAssets().open("qa-tun.crt")) {
                    ks.setCertificateEntry("fixture",java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in));
                }
                javax.net.ssl.TrustManagerFactory tm=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
                tm.init(ks);
                javax.net.ssl.X509TrustManager trust=(javax.net.ssl.X509TrustManager)tm.getTrustManagers()[0];
                javax.net.ssl.SSLContext ssl=javax.net.ssl.SSLContext.getInstance("TLS");
                ssl.init(null,new javax.net.ssl.TrustManager[]{trust},null);
                speedClient=client.newBuilder().sslSocketFactory(ssl.getSocketFactory(),trust).build();
            } catch(Exception e) { throw new IOException("QA TLS fixture unavailable",e); }
        } else speedClient=client;
    }

    String configure(String config) throws JSONException {
        JSONObject root=new JSONObject(config);
        JSONObject settings=new JSONObject().put("allowTransparent",false)
                .put("accounts",new JSONArray().put(new JSONObject().put("user",user).put("pass",pass)));
        root.getJSONArray("inbounds").put(new JSONObject().put("tag","scan-http")
                .put("listen","127.0.0.1").put("port",port).put("protocol","http").put("settings",settings));
        routeSpeedTarget(root);
        return root.toString();
    }

    /** Diagnostic inlet on a live tunnel. Always proxy, independent of user rules. */
    String configureLive(String config,boolean xray) throws JSONException {
        JSONObject root;
        if(xray) {
            root=new JSONObject(configure(config));
            JSONObject route=root.optJSONObject("routing");
            if(route==null) {route=new JSONObject();root.put("routing",route);}
            JSONArray previous=route.optJSONArray("rules");
            JSONArray rules=new JSONArray();
            if(previous!=null) for(int i=0;i<previous.length();i++) rules.put(previous.get(i));
            // Existing rules match only TUN or the dedicated SS speed target.
            rules.put(new JSONObject().put("type","field")
                .put("inboundTag",new JSONArray().put("scan-http")).put("outboundTag","proxy"));
            route.put("rules",rules);
        } else {
            root=new JSONObject(config);
            root.getJSONArray("inbounds").put(new JSONObject().put("type","http").put("tag","scan-http")
                .put("listen","127.0.0.1").put("listen_port",port).put("users",new JSONArray()
                .put(new JSONObject().put("username",user).put("password",pass))));
            JSONObject route=root.getJSONObject("route");
            JSONArray previous=route.optJSONArray("rules");
            JSONArray rules=new JSONArray().put(new JSONObject().put("inbound","scan-http").put("action","route").put("outbound","proxy"));
            if(previous!=null) for(int i=0;i<previous.length();i++) rules.put(previous.get(i));
            route.put("rules",rules);
        }
        return root.toString();
    }

    // Build a loopback-only authenticated listener, with no TUN or direct route.
    String configureStandalone(String config,boolean xray) throws JSONException {
        JSONObject root=new JSONObject(config);
        if(xray) {
            JSONArray out=root.getJSONArray("outbounds");
            // The generated first outbound is the selected profile. Strip DNS
            // helper outbounds/rules that only apply to an established TUN.
            JSONObject primary=out.getJSONObject(0);
            JSONArray kept=new JSONArray().put(primary);
            for(int i=1;i<out.length();i++) {
                JSONObject item=out.getJSONObject(i);
                if(ChainSettings.validPair(primary,item,true))kept.put(item);
            }
            JSONObject stream=primary.optJSONObject("streamSettings");
            JSONObject sock=stream==null?null:stream.optJSONObject("sockopt");
            if(sock!=null&&ChainSettings.ENTRY.equals(sock.optString("dialerProxy"))&&kept.length()!=2)
                throw new JSONException("Missing chain entry");
            root.put("outbounds",kept);
            root.put("inbounds",new JSONArray());
            root.remove("routing"); root.remove("dns");
            return configure(root.toString());
        }
        root=new JSONObject(PreflightConfig.singBox(config));
        root.put("inbounds",new JSONArray().put(new JSONObject()
                .put("type","http").put("tag","scan-http").put("listen","127.0.0.1")
                .put("listen_port",port).put("users",new JSONArray().put(new JSONObject()
                    .put("username",user).put("password",pass)))));
        return root.toString();
    }

    /** Resolve the speed endpoint inside Xray with its existing tunnel-routed
     * DoH. Only the SS measurement route changes; ordinary traffic and
     * stateful non-SS outbounds retain their original settings. */
    static void routeSpeedTarget(JSONObject root) throws JSONException {
        JSONArray outbounds=root.optJSONArray("outbounds");
        if(outbounds==null || outbounds.length()==0) return;
        JSONObject primary=outbounds.getJSONObject(0);
        if(!"shadowsocks".equals(primary.optString("protocol")) ||
                !"proxy".equals(primary.optString("tag")) || !root.has("dns")) return;
        JSONObject resolved=new JSONObject(primary.toString()).put("tag",SPEED_OUTBOUND)
                .put("targetStrategy","ForceIPv4v6");
        outbounds.put(resolved);
        JSONObject routing=root.optJSONObject("routing");
        if(routing==null) { routing=new JSONObject(); root.put("routing",routing); }
        JSONArray previous=routing.optJSONArray("rules");
        JSONArray domains=new JSONArray();
        for(String host:SPEED_HOSTS) domains.put("full:"+host);
        JSONArray rules=new JSONArray().put(new JSONObject().put("type","field")
                .put("inboundTag",new JSONArray().put("scan-http"))
                .put("domain",domains)
                .put("port",443).put("outboundTag",SPEED_OUTBOUND));
        if(previous!=null) for(int i=0;i<previous.length();i++) rules.put(previous.get(i));
        routing.put("rules",rules);
    }

    synchronized void cancel() { if(activeCall!=null) activeCall.cancel(); }
    public synchronized void close() {
        closed=true;
        cancel();
        client.connectionPool().evictAll();
        client.dispatcher().executorService().shutdown();
    }

    private synchronized void attach(Call call,BooleanSupplier cancelled) throws IOException {
        if(closed || cancelled.getAsBoolean()) throw new IOException("cancelled");
        if(activeCall!=null) throw new IOException("speed already running");
        activeCall=call;
    }
    private synchronized void detach(Call call) { if(activeCall==call) activeCall=null; }

    /** Short authenticated HTTPS verification on the existing instance.
     * No DNS/direct fallback in Java. A failure is not proof the core is dead. */
    Checks.Result quickVerify(BooleanSupplier cancelled) { return quickVerify(cancelled,6000); }
    Checks.Result quickVerify(BooleanSupplier cancelled,long budgetMs) {
        probeTrace="";
        try{return ProbeDeadline.run(()->quickVerifyWithin(cancelled,budgetMs),budgetMs,cancelled,this::cancel);}
        catch(Exception failure){
            if(cancelled.getAsBoolean())return new Checks.Result(-1,"Отмена",false);
            String reason=Checks.reason(failure);
            probeTrace+="HTTPS · внешний предел / "+probePhase+" · "+reason+"\n";
            return new Checks.Result(-1,reason,true);
        }
    }
    private Checks.Result quickVerifyWithin(BooleanSupplier cancelled,long budgetMs) {
        long deadline=android.os.SystemClock.elapsedRealtime()+budgetMs;
        final long perTarget=Math.max(1,budgetMs/3);
        probeTrace="";
        BooleanSupplier stopped=()->cancelled.getAsBoolean()||Thread.currentThread().isInterrupted();
        return Checks.run(url->{
            final String target=url.contains("cloudflare")?"Cloudflare":url.contains("gstatic")?"Gstatic":"Google";
            probePhase="local-connect";
            probeConnectMs=-1;probeTlsMs=-1;probeHeadersMs=-1;
            long left=deadline-android.os.SystemClock.elapsedRealtime();
            if(left<=0) throw new SocketTimeoutException("probe timeout");
            if(stopped.getAsBoolean()) throw new IOException("cancelled");
            Request request=new Request.Builder().url(qaFixture?"https://198.51.100.42/check":url).header("Cache-Control","no-cache")
                    .header("Accept-Encoding","identity").header("Connection","close").build();
            Call call=(qaFixture?speedClient:client).newCall(request);
            call.timeout().timeout(Math.min(perTarget,left),TimeUnit.MILLISECONDS);
            attach(call,stopped);
            long start=System.nanoTime();
            try(Response response=call.execute()) {
                ResponseBody body=response.body();
                if((qaFixture?response.code()!=200:!Checks.validProbeStatus(url,response.code())) ||
                        (response.code()!=204 && (body==null || body.byteStream().read()<0)))
                    throw new IOException("invalid status or empty response");
                if(stopped.getAsBoolean()) throw new IOException("cancelled");
                probeTrace+=target+" · "+probePhase+" · HTTP "+response.code()+probeTimes(start)+"\n";
                return Math.max(1,(System.nanoTime()-start)/1_000_000L);
            } catch(IOException failure){
                probeTrace+=target+" · "+probePhase+" · "+Checks.reason(failure)+probeTimes(start)+"\n";
                throw failure;
            } finally { detach(call); }
        },stopped);
    }

    static boolean validRange(int size,String range,long length,String encoding) {
        return length==size && (encoding==null || "identity".equalsIgnoreCase(encoding))
                && (("bytes 0-"+(size-1)+"/100000000").equals(range)
                || ("bytes 0-"+(size-1)+"/104857600").equals(range));
    }

    private volatile String speedDiagnostic="";
    private volatile String speedHistory="";
    String speedDiagnostic(){return speedHistory.isEmpty()?speedDiagnostic:speedHistory;}
    double download(int size,BooleanSupplier cancelled) throws Exception { return download(size,cancelled,SPEED_BUDGET_MS); }
    double download(int size,BooleanSupplier cancelled,long budgetMs) throws Exception {
        return download(size,cancelled,budgetMs,false);
    }
    double downloadBatch(int size,BooleanSupplier cancelled) throws Exception {
        return downloadBatch(size,cancelled,n->{});
    }
    double downloadBatch(int size,BooleanSupplier cancelled,java.util.function.LongConsumer payload) throws Exception {
        return downloadBatch(size,cancelled,payload,pro.igla.tunspeed.SpeedProbePolicy.BATCH_TARGET_MS);
    }
    double downloadBatch(int size,BooleanSupplier cancelled,java.util.function.LongConsumer payload,long budgetMs) throws Exception {
        return download(size,cancelled,budgetMs,true,payload);
    }
    private double download(int size,BooleanSupplier cancelled,long budgetMs,boolean batch) throws Exception {
        return download(size,cancelled,budgetMs,batch,n->{});
    }
    private double download(int size,BooleanSupplier cancelled,long budgetMs,boolean batch,java.util.function.LongConsumer payload) throws Exception {
        speedDiagnostic="";speedHistory="";
        long outer= batch?pro.igla.tunspeed.SpeedProbePolicy.batchBudget(budgetMs)+1000:budgetMs;
        return ProbeDeadline.run(()->downloadWithin(size,()->cancelled.getAsBoolean()||Thread.currentThread().isInterrupted(),budgetMs,batch,payload),
                outer,cancelled,this::cancel);
    }
    private double downloadWithin(int size,BooleanSupplier cancelled,long budgetMs,boolean batch,java.util.function.LongConsumer payload) throws Exception {
        if(size<=0 || size>TunTraffic.MANUAL_BYTES) throw new IllegalArgumentException("sample size");
        long deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(budgetMs);
        IOException last=new IOException("speed endpoint unavailable");
        // An independent service avoids treating a Hetzner-specific EOF as a slow VPN.
        String[] targets=qaFixture?new String[]{"198.51.100.42"}:
                new String[]{"speed.cloudflare.com",SPEED_HOSTS[0],SPEED_HOSTS[1],SPEED_HOSTS[2]};
        for(int attempt=0;attempt<pro.igla.tunspeed.SpeedProbePolicy.attempts(targets.length,batch);attempt++) {
            String host=targets[attempt%targets.length];
            if(cancelled.getAsBoolean()) throw new IOException("cancelled");
            long left=TimeUnit.NANOSECONDS.toMillis(deadline-System.nanoTime());
            if(!batch&&left<=0) break;
            try {
                long timeout=batch?budgetMs:pro.igla.tunspeed.SpeedProbePolicy.timeout(left,budgetMs<=4500?2000:5000);
                android.util.Log.i("IglaSpeed","speed attempt="+(attempt+1)+" target="+host+" budget_ms="+timeout+" batch="+batch);
                double result=downloadFrom(host,size,timeout,cancelled,payload,batch);
                android.util.Log.i("IglaSpeed","Xray speed target="+host+" mbps="+result);
                return result;
            } catch(IOException failure) {
                if(cancelled.getAsBoolean()) throw new IOException("cancelled",failure);
                last=failure;
                speedHistory+=(speedHistory.isEmpty()?"":"\n")+"Попытка "+(attempt+1)+" · "+speedDiagnostic+" · "+Checks.reason(failure);
                android.util.Log.i("IglaSpeed","Xray speed target="+host+" failed="+failure.getClass().getSimpleName());
            }
        }
        throw last;
    }

    private double downloadFrom(String host,int size,long timeoutMs,BooleanSupplier cancelled,java.util.function.LongConsumer payload,boolean batch) throws IOException {
        boolean cloudflare="speed.cloudflare.com".equals(host);
        Request.Builder builder=new Request.Builder().url(cloudflare
                ?"https://speed.cloudflare.com/__down?bytes="+size:"https://"+host+"/100MB.bin")
                .header("Accept-Encoding","identity").header("Cache-Control","no-cache").header("Connection","close");
        if(!cloudflare) builder.header("Range","bytes=0-"+(size-1));
        Request request=builder.build();
        OkHttpClient probeClient=batch?speedClient.newBuilder().connectTimeout(timeoutMs,TimeUnit.MILLISECONDS)
            .readTimeout(timeoutMs,TimeUnit.MILLISECONDS).writeTimeout(timeoutMs,TimeUnit.MILLISECONDS).build():speedClient;
        Call call=probeClient.newCall(request);
        call.timeout().timeout(timeoutMs,TimeUnit.MILLISECONDS);
        attach(call,cancelled);
        int status=-1,total=0;
        long began=System.nanoTime();
        String phase="ожидание HTTP";
        speedDiagnostic=host+" · HTTP — · 0/"+size+" байт · лимит "+timeoutMs+" мс · "+phase;
        try(Response response=call.execute()) {
            status=response.code();phase="проверка ответа";
            if(status!=(cloudflare?200:206))throw new IOException("HTTP "+status);
            ResponseBody body=response.body();
            if(body==null || (cloudflare
                    ? response.code()!=200 || (body.contentLength()!=-1 && body.contentLength()!=size)
                        || (response.header("Content-Encoding")!=null && !"identity".equalsIgnoreCase(response.header("Content-Encoding")))
                    : response.code()!=206 || !validRange(size,response.header("Content-Range"),body.contentLength(),response.header("Content-Encoding"))))
                throw new IOException("speed endpoint range unsupported");
            long start=System.nanoTime();
            phase="чтение тела";
            byte[] buffer=new byte[8192];
            try(InputStream in=body.byteStream()) {
                while(total<size) {
                    if(cancelled.getAsBoolean()) throw new IOException("cancelled");
                    int n=in.read(buffer,0,Math.min(buffer.length,size-total));
                    if(n<0) throw new IOException("speed sample truncated");
                    total+=n;payload.accept(n);
                    speedDiagnostic=host+" · HTTP "+status+" · "+total+"/"+size+" байт · "+phase;
                }
            }
            if(cancelled.getAsBoolean()) throw new IOException("cancelled");
            return TunTraffic.mbps(total,Math.max(1,(System.nanoTime()-start)/1_000_000L));
        } catch(java.io.InterruptedIOException timeout) {
            if(cancelled.getAsBoolean()) throw new IOException("cancelled",timeout);
            throw new SocketTimeoutException("speed timeout");
        } finally {
            speedDiagnostic=host+" · HTTP "+(status<0?"—":status)+" · "+total+"/"+size+" байт · "+phase+" · "+((System.nanoTime()-began)/1_000_000L)+"/"+timeoutMs+" мс";
            detach(call);
        }
    }
}

