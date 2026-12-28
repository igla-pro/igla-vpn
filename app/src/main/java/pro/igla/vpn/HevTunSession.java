package pro.igla.vpn;

import android.content.Context;
import java.io.*;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.function.BooleanSupplier;

/** Optional upstream Android AAR (2.18.0 JNI ABI). The service owns the borrowed TUN FD. */
final class HevTunSession implements AutoCloseable {
    private static final Object LOCK=new Object();
    private static HevTunSession owner;
    private final Method start,stop,running;
    private File config;
    private android.os.ParcelFileDescriptor nativeFd;
    private volatile boolean started,closing;

    static boolean packaged(){return BuildConfig.HEV_TUN;}
    HevTunSession()throws IOException{
        if(!packaged())throw new IOException("Независимый tun2socks не включён в APK");
        try{
            Class<?> api=Class.forName("hev.htproxy.TProxyService");
            start=api.getMethod("TProxyStartService",String.class,int.class);
            stop=api.getMethod("TProxyStopService");
            running=api.getMethod("TProxyIsRunning");
        }catch(ReflectiveOperationException|LinkageError failure){throw new IOException("HEV JNI недоступен",failure);}
    }
    private static boolean call(Method method,Object... args)throws IOException{
        try{return Boolean.TRUE.equals(method.invoke(null,args));}
        catch(ReflectiveOperationException|LinkageError failure){throw new IOException("HEV JNI: "+method.getName(),failure);}
    }
    void open(Context context,int fd,int mtu,int port,String user,String pass)throws IOException{
        if(fd<0||mtu<1280||mtu>9000||port<1||port>65535||
                !user.matches("[a-f0-9]{32}")||!pass.matches("[a-f0-9]{32}"))throw new IOException("HEV: invalid local config");
        synchronized(LOCK){
            if(owner!=null||call(running))throw new IOException("HEV: предыдущий сеанс не остановлен");
            owner=this;
            try{
                config=File.createTempFile("igla-hev-",".yml",context.getCacheDir());
                String yaml="tunnel:\n  mtu: "+mtu+"\n  ipv4: 198.18.0.1\n  ipv6: 'fd83:2::1'\n  icmp: 'off'\n"+
                    "socks5:\n  address: 127.0.0.1\n  port: "+port+"\n  udp: 'udp'\n  username: '"+user+"'\n  password: '"+pass+"'\n"+
                    "misc:\n  max-session-count: 48\n  connect-timeout: 10000\n  tcp-read-write-timeout: 300000\n  udp-read-write-timeout: 60000\n  log-level: error\n";
                try(FileOutputStream out=new FileOutputStream(config)){out.write(yaml.getBytes(StandardCharsets.UTF_8));}
                nativeFd=android.os.ParcelFileDescriptor.fromFd(fd);
                if(!call(start,config.getAbsolutePath(),nativeFd.getFd()))throw new IOException("HEV: native start rejected");
                started=true;
            }catch(IOException|RuntimeException failure){
                // A failed native invocation may have started a thread; join
                // before releasing the FD or permitting a second owner.
                try{close();}catch(IOException cleanup){failure.addSuppressed(cleanup);}
                throw failure;
            }
        }
    }
    boolean isRunning(){
        // The native runtime is process-wide. Never poll while JNI stop/start
        // is mutating its state, or from a stale Java session.
        synchronized(LOCK){
            if(owner!=this||!started||closing)return false;
            try{return call(running);}catch(IOException failure){return false;}
        }
    }
    void watch(BooleanSupplier stopping,BooleanSupplier pathAlive,Runnable exited){
        Thread thread=new Thread(()->{
            try{
                while(!closing&&!stopping.getAsBoolean()){
                    if(!isRunning()||!pathAlive.getAsBoolean()){exited.run();return;}
                    Thread.sleep(250);
                }
            }catch(InterruptedException e){Thread.currentThread().interrupt();}
        },"igla-hev-watch");thread.setDaemon(true);thread.start();
    }
    @Override public void close()throws IOException{
        synchronized(LOCK){
            closing=true;
            if(owner==this){
                if(!call(stop)||call(running))throw new IOException("HEV: native stop not confirmed");
                started=false;owner=null;
            }
            if(nativeFd!=null){nativeFd.close();nativeFd=null;}
            if(config!=null){config.delete();config=null;}
        }
    }
}
