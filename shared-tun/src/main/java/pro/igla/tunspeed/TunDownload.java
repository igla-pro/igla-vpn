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
    private static final String[] TARGETS = {
        "https://speed.cloudflare.com/__down",
        "https://fsn1-speed.hetzner.com/100MB.bin",
        "https://nbg1-speed.hetzner.com/100MB.bin",
        "https://hel1-speed.hetzner.com/100MB.bin"
    };
    private TunDownload() {}
    public static double download(Context context,int size,BooleanSupplier cancelled) throws Exception {
        return download(context,size,cancelled,TARGETS,null);
    }
    public static double download(Context context,int size,BooleanSupplier cancelled,
                                  String[] targets, SSLSocketFactory testTls) throws Exception {
        if(size<=0 || size>1048576) throw new IllegalArgumentException("sample size");
        ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
        long deadline=SystemClock.elapsedRealtime()+15000;
        Network n;
        while(true) {
            if(cancelled.getAsBoolean()) throw new IOException("cancelled");
            n=cm.getActiveNetwork();
            NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
            if(caps!=null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) break;
            if(SystemClock.elapsedRealtime()+11500>=deadline) throw new IOException("TUN default network unavailable");
            Thread.sleep(100);
        }
        IOException last=new IOException("speed endpoint unavailable");
        for(String target:targets) {
            check(cm,n,cancelled);
            long remaining=deadline-SystemClock.elapsedRealtime();
            if(remaining<=0) throw new SocketTimeoutException("speed timeout");
            long attemptEnd=Math.min(deadline,SystemClock.elapsedRealtime()+(targets.length==1?10000:5000));
            HttpURLConnection c=null;
            try {
                boolean cloudflare=target.contains("speed.cloudflare.com/__down");
                URL url=new URL(cloudflare?target+"?bytes="+size:target);
                if(!"https".equals(url.getProtocol())) throw new IOException("HTTPS required");
                c=(HttpURLConnection)n.openConnection(url,Proxy.NO_PROXY);
                if(testTls!=null) ((HttpsURLConnection)c).setSSLSocketFactory(testTls);
                c.setConnectTimeout((int)Math.max(1,attemptEnd-SystemClock.elapsedRealtime()));
                c.setReadTimeout((int)Math.max(1,attemptEnd-SystemClock.elapsedRealtime()));
                c.setUseCaches(false);
                c.setInstanceFollowRedirects(false);
                c.setRequestProperty("Accept-Encoding","identity");
                c.setRequestProperty("Connection","close");
                if(!cloudflare) c.setRequestProperty("Range","bytes=0-"+(size-1));
                String expected="bytes 0-"+(size-1)+"/";
                int code=c.getResponseCode();
                long length=c.getContentLengthLong();
                if((cloudflare ? code!=200 || (length!=-1 && length!=size)
                    : code!=206 || !((expected+"100000000").equals(c.getHeaderField("Content-Range")) ||
                       (expected+"104857600").equals(c.getHeaderField("Content-Range"))) || length!=size) ||
                    (c.getContentEncoding()!=null && !"identity".equalsIgnoreCase(c.getContentEncoding())))
                    throw new IOException("speed endpoint range unsupported");
                long start=SystemClock.elapsedRealtime();
                int total=0;
                try(InputStream in=c.getInputStream()) {
                    byte[] b=new byte[8192];
                    while(total<size) {
                        check(cm,n,cancelled);
                        long left=attemptEnd-SystemClock.elapsedRealtime();
                        if(left<=0) throw new SocketTimeoutException("speed timeout");
                        c.setReadTimeout((int)Math.max(1,left));
                        int count=in.read(b,0,Math.min(b.length,size-total));
                        if(count<0) throw new IOException("speed sample truncated");
                        total+=count;
                    }
                }
                check(cm,n,cancelled);
                if(SystemClock.elapsedRealtime()>attemptEnd) throw new SocketTimeoutException("speed timeout");
                double mbps=total*8.0/Math.max(1, SystemClock.elapsedRealtime()-start)/1000;
                android.util.Log.i("TunSpeed","HTTPS TUN bytes="+total+" mbps="+mbps+" host="+url.getHost());
                return mbps;
            } catch(IOException e) {
                check(cm,n,cancelled);
                last=e;
                android.util.Log.i("TunSpeed","HTTPS TUN attempt failed: "+e.getClass().getSimpleName());
            } finally { if(c!=null) c.disconnect(); }
        }
        throw last;
    }
    private static void check(ConnectivityManager cm,Network expected,BooleanSupplier cancelled) throws IOException {
        if(cancelled.getAsBoolean()) throw new IOException("cancelled");
        Network current=cm.getActiveNetwork();
        NetworkCapabilities caps=current==null?null:cm.getNetworkCapabilities(current);
        if(!expected.equals(current) || caps==null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("TUN network changed");
    }
}
