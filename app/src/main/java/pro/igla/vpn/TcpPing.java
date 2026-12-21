package pro.igla.vpn;

import android.net.Network;
import android.os.SystemClock;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Direct TCP connect latency; DNS, TLS, proxy negotiation and VPN setup are excluded. */
final class TcpPing {
    static final int DEFAULT_TIMEOUT_MS=3000;
    static long measure(Network network,ChainSettings.Endpoint endpoint,int timeoutMs){
        AtomicReference<Socket> active=new AtomicReference<>();
        long deadline=SystemClock.elapsedRealtime()+timeoutMs;
        FutureTask<Long> task=new FutureTask<>(()->{
            for(InetAddress ip:network.getAllByName(endpoint.host)){
                if(Thread.currentThread().isInterrupted()||SystemClock.elapsedRealtime()>=deadline)break;
                try(Socket socket=network.getSocketFactory().createSocket()){
                    active.set(socket);
                    if(Thread.currentThread().isInterrupted())break;
                    int remaining=(int)(deadline-SystemClock.elapsedRealtime());
                    if(remaining<=0)break;
                    long start=SystemClock.elapsedRealtime();
                    socket.connect(new InetSocketAddress(ip,endpoint.port),remaining);
                    return Math.max(1,SystemClock.elapsedRealtime()-start);
                }catch(java.io.IOException ignored){}finally{active.set(null);}
            }
            return -1L;
        });
        Thread thread=new Thread(task,"igla-tcp-ping");thread.setDaemon(true);thread.start();
        try{return task.get(timeoutMs,TimeUnit.MILLISECONDS);}
        catch(InterruptedException interrupted){Thread.currentThread().interrupt();return -1;}
        catch(Exception failed){return -1;}
        finally{task.cancel(true);Socket socket=active.getAndSet(null);if(socket!=null)try{socket.close();}catch(Exception ignored){}}
    }
}
