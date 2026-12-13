package pro.igla.tunspeed;

import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.*;
import java.io.*;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.*;

/** No launcher or user credentials. Only the signature-authorized VPN app may request a download. */
public final class SpeedService extends Service {
    private static final int START=1,CANCEL=2,RESULT=3;
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final java.util.Map<IBinder,AtomicBoolean> requests=new java.util.HashMap<>();
    private final Messenger messenger=new Messenger(new Handler(Looper.getMainLooper(),this::message));
    @Override public IBinder onBind(Intent intent) { return messenger.getBinder(); }
    private boolean message(Message m) {
        if(m.replyTo==null || getPackageManager().checkSignatures(m.sendingUid,android.os.Process.myUid())!=PackageManager.SIGNATURE_MATCH)
            return true;
        String[] pkgs=getPackageManager().getPackagesForUid(m.sendingUid);
        if(pkgs==null || !java.util.Arrays.asList(pkgs).contains("pro.igla.vpn")) return true;
        IBinder key=m.replyTo.getBinder();
        if(m.what==CANCEL) {
            AtomicBoolean old=requests.remove(key); if(old!=null) old.set(true);
        } else if(m.what==START) {
            final Messenger reply=m.replyTo;
            final int size=m.arg1;
            if(size<=0 || size>1048576 || requests.containsKey(key)) return true;
            final AtomicBoolean cancelled=new AtomicBoolean();
            requests.put(key,cancelled);
            worker.execute(()->{
                Bundle out=new Bundle();
                try {
                    double speed=BuildConfig.QA_FIXTURE
                        ? TunDownload.download(this,size,cancelled::get,new String[]{"https://198.51.100.42/100MB.bin"},qaTls())
                        : TunDownload.download(this,size,cancelled::get);
                    out.putBoolean("ok",true); out.putDouble("mbps",speed);
                } catch(Exception e) {
                    out.putBoolean("ok",false); out.putString("error",category(e));
                }
                new Handler(Looper.getMainLooper()).post(()->{
                    if(requests.get(key)!=cancelled) return;
                    requests.remove(key);
                    if(!cancelled.get()) try {
                        Message result=Message.obtain(null,RESULT); result.setData(out); reply.send(result);
                    } catch(RemoteException ignored) {}
                });
            });
        }
        return true;
    }
    private static String category(Exception e) {
        String msg=String.valueOf(e.getMessage());
        if(e instanceof java.net.SocketTimeoutException || msg.contains("timeout")) return "timeout";
        if(msg.contains("TUN")) return "network";
        if(msg.contains("range")) return "range";
        if(e instanceof SSLException) return "tls";
        if(e instanceof java.net.UnknownHostException) return "dns";
        if(e instanceof EOFException || msg.contains("truncated")) return "eof";
        if(msg.contains("cancelled")) return "cancelled";
        return "unavailable";
    }
    private SSLSocketFactory qaTls() throws Exception {
        if(!BuildConfig.QA_FIXTURE) throw new SecurityException("QA only");
        KeyStore ks=KeyStore.getInstance(KeyStore.getDefaultType()); ks.load(null,null);
        try(InputStream in=getAssets().open("qa-tun.crt")) {
            ks.setCertificateEntry("fixture",CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(ks);
        SSLContext ssl=SSLContext.getInstance("TLS"); ssl.init(null,tm.getTrustManagers(),null);
        return ssl.getSocketFactory();
    }
    @Override public boolean onUnbind(Intent intent) {
        for(AtomicBoolean cancelled:requests.values()) cancelled.set(true);
        requests.clear();
        return false;
    }
    @Override public void onDestroy() { onUnbind(null); worker.shutdownNow(); super.onDestroy(); }
}
