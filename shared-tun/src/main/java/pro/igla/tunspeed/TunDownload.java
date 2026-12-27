package pro.igla.tunspeed;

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
import java.net.SocketTimeoutException;
import java.util.function.BooleanSupplier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;

public final class TunDownload {
    private TunDownload() {}
    private static final java.util.concurrent.ScheduledThreadPoolExecutor DEADLINES = new java.util.concurrent.ScheduledThreadPoolExecutor(2,r->{
        Thread t=new Thread(r,"igla-tun-speed-deadline");t.setDaemon(true);return t;
    });
    static { DEADLINES.setRemoveOnCancelPolicy(true); }
    public static final class DiagnosticFailure extends IOException {
        public DiagnosticFailure(String detail,Throwable cause){super(detail,cause);}
    }
    public static double download(Context context,int size,BooleanSupplier cancelled) throws Exception {
        return download(context,size,cancelled,SpeedEndpoints.manualUrls(),null);
    }
    public static double download(Context context,int size,BooleanSupplier cancelled,
                                  String[] targets, SSLSocketFactory testTls) throws Exception {
        return download(context,size,cancelled,targets,testTls,false);
    }
    public static double downloadBatch(Context context,int size,BooleanSupplier cancelled) throws Exception {
        return downloadBatch(context,size,cancelled,SpeedEndpoints.batchUrls(),null);
    }
    public static double downloadBatch(Context context,int size,BooleanSupplier cancelled,
                                        String[] targets, SSLSocketFactory testTls) throws Exception {
        return downloadBatch(context,size,cancelled,targets,testTls,n->{});
    }
    public static double downloadBatch(Context context,int size,BooleanSupplier cancelled,java.util.function.LongConsumer payload) throws Exception {
        return downloadBatch(context,size,cancelled,SpeedEndpoints.batchUrls(),null,payload);
    }
    public static double downloadBatch(Context context,int size,BooleanSupplier cancelled,
                                       String[] targets,SSLSocketFactory testTls,java.util.function.LongConsumer payload) throws Exception {
        return downloadBatch(context,size,cancelled,targets,testTls,payload,SpeedProbePolicy.BATCH_TARGET_MS);
    }
    public static double downloadBatch(Context context,int size,BooleanSupplier cancelled,java.util.function.LongConsumer payload,long attemptMs) throws Exception {
        return downloadBatch(context,size,cancelled,SpeedEndpoints.batchUrls(),null,payload,attemptMs);
    }
    public static double downloadBatch(Context context,int size,BooleanSupplier cancelled,String[] targets,SSLSocketFactory testTls,java.util.function.LongConsumer payload,long attemptMs) throws Exception {
        SpeedProbePolicy.batchBudget(attemptMs);
        return download(context,size,cancelled,targets,testTls,true,payload,attemptMs);
    }
    private static double download(Context context,int size,BooleanSupplier cancelled,
                                   String[] targets, SSLSocketFactory testTls,boolean batch) throws Exception {
        return download(context,size,cancelled,targets,testTls,batch,n->{},SpeedProbePolicy.BATCH_TARGET_MS);
    }
    private static double download(Context context,int size,BooleanSupplier cancelled,
                                   String[] targets, SSLSocketFactory testTls,boolean batch,java.util.function.LongConsumer payload,long attemptMs) throws Exception {
        if(size<=0 || size>1048576) throw new IllegalArgumentException("sample size");
        ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
        long startBudget=SystemClock.elapsedRealtime();
        long deadline=startBudget+15000; // manual measurement only
        Network n;
        while(true) {
            if(cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) throw new IOException("cancelled");
            n=cm.getActiveNetwork();
            NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
            if(caps!=null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) break;
            if(SystemClock.elapsedRealtime()-startBudget>=3500) throw new IOException("TUN default network unavailable");
            Thread.sleep(100);
        }
        IOException last=new IOException("speed endpoint unavailable");
        StringBuilder history=new StringBuilder();
        for(int attempt=0;attempt<SpeedProbePolicy.attempts(targets.length,batch);attempt++) {
            String target=targets[attempt%targets.length];
            check(cm,n,cancelled);
            long remaining=deadline-SystemClock.elapsedRealtime();
            if(!batch&&remaining<=0) break;
            long timeout=batch?attemptMs:SpeedProbePolicy.timeout(remaining,targets.length==1?10000:5000);
            long attemptEnd=SystemClock.elapsedRealtime()+timeout;
            android.util.Log.i("TunSpeed","speed attempt="+(attempt+1)+" budget_ms="+timeout+" batch="+batch);
            HttpURLConnection c=null;
            java.util.concurrent.ScheduledFuture<?> deadlineTask=null;
            int code=-1,total=0;
            String phase="ожидание HTTP";
            long began=SystemClock.elapsedRealtime();
            try {
                boolean cloudflare=SpeedEndpoints.sized(target);
                URL url=new URL(SpeedEndpoints.requestUrl(target,size));
                if(!"https".equals(url.getProtocol())) throw new IOException("HTTPS required");
                c=(HttpURLConnection)n.openConnection(url,Proxy.NO_PROXY);
                if(batch){
                    final HttpURLConnection attemptConnection=c;
                    deadlineTask=DEADLINES.schedule(attemptConnection::disconnect,Math.max(1,attemptEnd-SystemClock.elapsedRealtime()),java.util.concurrent.TimeUnit.MILLISECONDS);
                }
                if(testTls!=null) ((HttpsURLConnection)c).setSSLSocketFactory(testTls);
                c.setConnectTimeout((int)Math.max(1,attemptEnd-SystemClock.elapsedRealtime()));
                c.setReadTimeout((int)Math.max(1,attemptEnd-SystemClock.elapsedRealtime()));
                c.setUseCaches(false);
                c.setInstanceFollowRedirects(false);
                c.setRequestProperty("Accept-Encoding","identity");
                c.setRequestProperty("Connection","close");
                if(!cloudflare) c.setRequestProperty("Range","bytes=0-"+(size-1));
                code=c.getResponseCode();phase="проверка ответа";
                SpeedEndpoints.validateResponse(cloudflare,code,size,c.getHeaderField("Content-Range"),
                    c.getContentLengthLong(),c.getContentEncoding());
                if(batch&&SystemClock.elapsedRealtime()>=attemptEnd)throw new SocketTimeoutException("speed timeout");
                long start=SystemClock.elapsedRealtime();
                phase="чтение тела";
                try(InputStream in=c.getInputStream()) {
                    byte[] b=new byte[8192];
                    while(total<size) {
                        check(cm,n,cancelled);
                        long left=attemptEnd-SystemClock.elapsedRealtime();
                        if(left<=0) throw new SocketTimeoutException("speed timeout");
                        c.setReadTimeout((int)Math.max(1,left));
                        int count=in.read(b,0,Math.min(b.length,size-total));
                        if(count<0) throw new IOException("speed sample truncated");
                        total+=count;payload.accept(count);
                    }
                }
                check(cm,n,cancelled);
                if(SystemClock.elapsedRealtime()>attemptEnd) throw new SocketTimeoutException("speed timeout");
                double mbps=total*8.0/Math.max(1, SystemClock.elapsedRealtime()-start)/1000;
                android.util.Log.i("TunSpeed","HTTPS TUN bytes="+total+" mbps="+mbps+" host="+url.getHost());
                return mbps;
            } catch(IOException e) {
                check(cm,n,cancelled);
                if(batch && SystemClock.elapsedRealtime()>=attemptEnd && !(e instanceof SpeedEndpoints.HttpStatusFailure)) {
                    SocketTimeoutException timeoutFailure=new SocketTimeoutException("speed timeout");
                    timeoutFailure.initCause(e);e=timeoutFailure;
                }
                last=e;
                if(history.length()>0)history.append("\n");
                history.append("Попытка ").append(attempt+1).append(" · ").append(SpeedEndpoints.host(target)).append(" · HTTP ").append(code<0?"—":String.valueOf(code)).append(" · ").append(total).append("/").append(size).append(" байт · ").append(phase).append(" · ").append(SystemClock.elapsedRealtime()-began).append("/").append(timeout).append(" мс · ").append(failureLabel(e));
                android.util.Log.i("TunSpeed","HTTPS TUN attempt failed: "+SpeedEndpoints.host(target)+" HTTP "+code+" · "+failureLabel(e)
                        +(testTls!=null?" · "+String.valueOf(e.getMessage()):""));
            } finally {
                if(deadlineTask!=null)deadlineTask.cancel(false);
                if(c!=null)c.disconnect();
            }
        }
        throw new DiagnosticFailure(history.toString(),last);
    }
    private static String failureLabel(IOException e) {
        if(e instanceof SpeedEndpoints.HttpStatusFailure)return "HTTP "+((SpeedEndpoints.HttpStatusFailure)e).status;
        if(e instanceof SocketTimeoutException)return "тайм-аут";
        if(e instanceof java.io.EOFException)return "соединение закрыто";
        String m=String.valueOf(e.getMessage()).toLowerCase(java.util.Locale.ROOT);
        if(m.contains("range unsupported"))return "сервер измерения не поддерживает диапазон";
        if(m.contains("sample truncated"))return "неполный ответ";
        if(m.contains("reset"))return "сервер сбросил соединение";
        if(m.contains("closed") || m.contains("unexpected end") || m.contains("broken pipe"))return "соединение закрыто";
        return e.getClass().getSimpleName();
    }
    private static void check(ConnectivityManager cm,Network expected,BooleanSupplier cancelled) throws IOException {
        if(cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) throw new IOException("cancelled");
        Network current=cm.getActiveNetwork();
        NetworkCapabilities caps=current==null?null:cm.getNetworkCapabilities(current);
        if(!expected.equals(current) || caps==null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("TUN network changed");
    }
}
