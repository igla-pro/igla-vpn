package pro.igla.vpn;

import android.content.*;
import android.content.pm.PackageManager;
import android.os.*;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

/** Requests a VPN-bound download from a separately installed, same-signer UID. */
final class TunSpeedClient {
    static final String PACKAGE="pro.igla.tunspeed";
    static final String SERVICE=PACKAGE+".SpeedService";
    private static final int START=1, CANCEL=2, RESULT=3;
    static double download(Context context,int bytes,BooleanSupplier cancelled) throws Exception {
        if(Looper.myLooper()==Looper.getMainLooper()) throw new IllegalStateException("worker required");
        PackageManager pm=context.getPackageManager();
        if(pm.checkSignatures(context.getPackageName(),PACKAGE)!=PackageManager.SIGNATURE_MATCH)
            throw new IOException("TUN speed helper missing or signature mismatch");
        HandlerThread thread=new HandlerThread("tun-speed-reply");
        thread.start();
        CountDownLatch ready=new CountDownLatch(1),finished=new CountDownLatch(1);
        AtomicReference<Messenger> remote=new AtomicReference<>();
        AtomicReference<Bundle> result=new AtomicReference<>();
        Messenger reply=new Messenger(new Handler(thread.getLooper(),m->{
            if(m.what==RESULT) { result.set(m.getData()); finished.countDown(); }
            return true;
        }));
        ServiceConnection connection=new ServiceConnection(){
            @Override public void onServiceConnected(ComponentName name,IBinder binder) {
                remote.set(new Messenger(binder)); ready.countDown();
            }
            @Override public void onServiceDisconnected(ComponentName name) { finished.countDown(); ready.countDown(); }
            @Override public void onNullBinding(ComponentName name) { ready.countDown(); }
            @Override public void onBindingDied(ComponentName name) { finished.countDown(); ready.countDown(); }
        };
        boolean bound=false;
        try {
            bound=context.bindService(new Intent().setComponent(new ComponentName(PACKAGE,SERVICE)),connection,Context.BIND_AUTO_CREATE);
            if(!bound) throw new IOException("TUN speed helper unavailable");
            waitFor(ready,3000,cancelled);
            Messenger endpoint=remote.get();
            if(endpoint==null) throw new IOException("TUN speed helper unavailable");
            Message request=Message.obtain(null,START,bytes,0);
            request.replyTo=reply;
            endpoint.send(request);
            waitFor(finished,19000,cancelled);
            Bundle data=result.get();
            if(data==null) throw new IOException("TUN speed helper disconnected");
            if(!data.getBoolean("ok")) {
                String code=data.getString("error","unknown");
                if("timeout".equals(code)) throw new SocketTimeoutException("speed timeout");
                if("network".equals(code)) throw new IOException("TUN network changed");
                if("range".equals(code)) throw new IOException("speed endpoint range unsupported");
                if("tls".equals(code)) throw new javax.net.ssl.SSLException("TLS verification failed");
                if("dns".equals(code)) throw new java.net.UnknownHostException("DNS");
                if("eof".equals(code)) throw new java.io.EOFException("speed sample truncated");
                throw new IOException("TUN speed helper "+code);
            }
            double speed=data.getDouble("mbps",-1);
            if(!Double.isFinite(speed)||speed<=0) throw new IOException("invalid speed result");
            return speed;
        } finally {
            Messenger endpoint=remote.get();
            if(endpoint!=null) try {
                Message cancel=Message.obtain(null,CANCEL); cancel.replyTo=reply; endpoint.send(cancel);
            } catch(RemoteException ignored) {}
            if(bound) context.unbindService(connection);
            thread.quitSafely();
        }
    }
    private static void waitFor(CountDownLatch latch,long ms,BooleanSupplier cancelled) throws Exception {
        long end=SystemClock.elapsedRealtime()+ms;
        while(true) {
            if(cancelled.getAsBoolean()) throw new IOException("cancelled");
            long left=end-SystemClock.elapsedRealtime();
            if(left<=0) throw new SocketTimeoutException("speed timeout");
            if(latch.await(Math.min(left,100),TimeUnit.MILLISECONDS)) {
                if(cancelled.getAsBoolean()) throw new IOException("cancelled");
                return;
            }
        }
    }
}
