package pro.igla.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import javax.net.ssl.*;

/** Foreground diagnostics and a service-owned optional TCP SOCKS entry. */
final class ByeDpiScanner {
    static final String DEFAULT_STRATEGIES = "Без модификации|\nSplit|--split 1\nSplit SNI|--split 1+s\nTLS record|--tlsrec 1+s\nDisorder|--disorder 1";
    static final String DEFAULT_HOSTS = "www.youtube.com\n discord.com\n www.google.com";
    private static final int TIMEOUT=5000;
    private final Context context;
    private final TunnelService vpnService;
    private ProtectBridge liveBridge;
    private final AtomicBoolean cancelled=new AtomicBoolean();
    private volatile Process process;
    private volatile Socket probeSocket;
    private final java.util.concurrent.ScheduledExecutorService watchdog=
        java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r->{Thread t=new Thread(r,"igla-byedpi-timeout");t.setDaemon(true);return t;});

    static File binary(Context c) {
        return new File(c.getApplicationInfo().nativeLibraryDir,"libigla_byedpi.so");
    }
    static boolean available(Context c) { File f=binary(c);return f.isFile()&&f.canExecute(); }
    ByeDpiScanner(Context c){context=c.getApplicationContext();vpnService=null;}
    ByeDpiScanner(TunnelService service){context=service.getApplicationContext();vpnService=service;}
    boolean isCancelled(){return cancelled.get();}
    void cancel(){
        cancelled.set(true);
        Socket s=probeSocket;if(s!=null)try{s.close();}catch(IOException ignored){}
        Process p=process;if(p!=null)p.destroyForcibly();
    }
    static final class Strategy {
        final String name;final List<String> args;
        Strategy(String name,List<String> args){this.name=name;this.args=Collections.unmodifiableList(args);}
    }
    static List<Strategy> strategies(String input) {
        if(input.length()>8192)throw new IllegalArgumentException("Слишком много параметров");
        List<Strategy> result=new ArrayList<>();Set<String> names=new HashSet<>();
        Map<String,String> aliases=new HashMap<>();
        aliases.put("-s","--split");aliases.put("-d","--disorder");aliases.put("-r","--tlsrec");
        aliases.put("-o","--oob");aliases.put("-q","--disoob");
        for(String line:input.split("\n")){
            if(line.trim().isEmpty())continue;
            int sep=line.indexOf('|');
            if(sep<=0)throw new IllegalArgumentException("Формат: название | параметры");
            String name=line.substring(0,sep).trim(),raw=line.substring(sep+1).trim();
            if(name.isEmpty()||name.length()>60||!names.add(name)||result.size()>=20)
                throw new IllegalArgumentException("До 20 стратегий с уникальными названиями");
            List<String> args=new ArrayList<>();
            if(!raw.isEmpty()){
                String[] tokens=raw.split("\\s+");
                if(tokens.length>24||tokens.length%2!=0)throw new IllegalArgumentException("Укажите пары параметр/значение");
                for(int i=0;i<tokens.length;i+=2){
                    String flag=aliases.getOrDefault(tokens[i],tokens[i]),value=tokens[i+1];
                    if(!Arrays.asList("--split","--disorder","--tlsrec","--oob","--disoob").contains(flag)
                            ||!value.matches("[0-9]{1,3}(\\+[shn][em]?)?"))
                        throw new IllegalArgumentException("Неподдерживаемый параметр стратегии: "+flag);
                    args.add(flag);args.add(value);
                }
            }
            result.add(new Strategy(name,args));
        }
        if(result.isEmpty())throw new IllegalArgumentException("Добавьте хотя бы одну стратегию");
        return result;
    }
    static List<String> hosts(String input){
        if(input.length()>2048)throw new IllegalArgumentException("Слишком много доменов");
        List<String> result=new ArrayList<>();
        for(String item:input.split("[\\s,]+")){
            if(item.isEmpty())continue;
            String h=IDN.toASCII(item,IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            if(h.length()>253||!h.contains(".")||!h.matches("[a-z0-9][a-z0-9.-]*[a-z0-9]")||h.matches("[0-9.]+"))
                throw new IllegalArgumentException("Введите домены без URL и портов");
            if(!result.contains(h))result.add(h);
            if(result.size()>6)throw new IllegalArgumentException("До 6 доменов");
        }
        if(result.isEmpty())throw new IllegalArgumentException("Добавьте домен");
        return result;
    }
    private Network ordinary() throws IOException {
        ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
        Network n=cm==null?null:cm.getActiveNetwork();
        NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
        if(caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))
            throw new IOException("Отключите VPN; требуется обычная сеть");
        return n;
    }
    private void check(Network expected)throws IOException{
        if(cancelled.get()||Thread.currentThread().isInterrupted())throw new InterruptedIOException("Проверка остановлена");
        if(vpnService!=null){
            if(!expected.equals(vpnService.coreUnderlyingNetwork()))throw new IOException("Сеть изменилась");
            return;
        }
        if(!expected.equals(ordinary()))throw new IOException("Сеть изменилась");
        IglaApp app=(IglaApp)context;
        if(app.state!=IglaApp.State.IDLE)throw new IOException("VPN запущен");
    }

    /** SCM_RIGHTS from the pinned upstream --protect-path flag. ACK only after successful bind.
     * Private filesystem socket, same UID and one FD per request. No ACK is a native failure. */
    private final class ProtectBridge implements Closeable {
        final File dir,path;
        final LocalSocket owner;
        final LocalServerSocket server;
        final Network network;
        final Thread thread;
        volatile boolean closed;
        ProtectBridge(Network n)throws IOException{
            network=n;
            dir=new File(context.getCacheDir(),"bd-"+UUID.randomUUID().toString().substring(0,12));
            if(!dir.mkdir())throw new IOException("Не удалось создать IPC");
            path=new File(dir,"s");
            if(path.getAbsolutePath().getBytes(StandardCharsets.UTF_8).length>=108){dir.delete();throw new IOException("Длинный путь IPC");}
            LocalSocket local=new LocalSocket(LocalSocket.SOCKET_STREAM);
            LocalServerSocket srv=null;
            try{
                local.bind(new LocalSocketAddress(path.getAbsolutePath(),LocalSocketAddress.Namespace.FILESYSTEM));
                srv=new LocalServerSocket(local.getFileDescriptor());
            }catch(IOException|RuntimeException e){try{local.close();}catch(IOException ignored){}path.delete();dir.delete();throw e;}
            owner=local;server=srv;
            thread=new Thread(this::serve,"igla-byedpi-fd");thread.setDaemon(true);thread.start();
        }
        void serve(){
            while(!closed){
                LocalSocket accepted;
                try{accepted=server.accept();}catch(IOException|RuntimeException failure){return;}
                try(LocalSocket peer=accepted){
                    peer.setSoTimeout(800);
                    if(peer.getPeerCredentials().getUid()!=android.os.Process.myUid())continue;
                    int value=peer.getInputStream().read();
                    FileDescriptor[] fds=peer.getAncillaryFileDescriptors();
                    try{
                        if(value!='1'||fds==null||fds.length!=1)continue;
                        check(network);
                        if(vpnService!=null){
                            try(android.os.ParcelFileDescriptor copy=android.os.ParcelFileDescriptor.dup(fds[0])){
                                if(!vpnService.protect(copy.getFd()))throw new IOException("VPN socket protection failed");
                            }
                        }
                        network.bindSocket(fds[0]);
                        peer.getOutputStream().write(1);
                        peer.getOutputStream().flush();
                    }finally{
                        if(fds!=null)for(FileDescriptor fd:fds)try{Os.close(fd);}catch(Exception ignored){}
                    }
                }catch(IOException|RuntimeException e){if(closed)return;}
            }
        }
        @Override public void close(){
            closed=true;
            try{Os.shutdown(owner.getFileDescriptor(),OsConstants.SHUT_RDWR);}catch(Exception ignored){}
            try{server.close();}catch(IOException ignored){}
            try{owner.close();}catch(IOException ignored){}
            thread.interrupt();
            path.delete();dir.delete();
        }
    }

    /** Worker-thread owned; the service must retain the hop across preflight and live TUN. */
    int openHop(Strategy strategy,Network network)throws IOException{
        if(vpnService==null||!available(context))throw new IOException("ByeDPI недоступен");
        check(network);
        try{
            liveBridge=new ProtectBridge(network);
            int port=choosePort();
            start(strategy,port,liveBridge,network);
            return port;
        }catch(IOException|RuntimeException failure){closeHop();throw failure;}
    }
    long verifyOpenHop(List<String> hosts,int port,Network network)throws IOException{
        return verifyOpenHop(hosts,port,network,Long.MAX_VALUE);
    }
    long verifyOpenHop(List<String> hosts,int port,Network network,long deadline)throws IOException{
        long sum=0;
        for(String host:hosts){
            check(network);
            if(SystemClock.elapsedRealtime()>=deadline)throw new SocketTimeoutException("ByeDPI: бюджет автоподбора");
            InetAddress[] addresses=network.getAllByName(host);
            if(addresses.length==0)throw new UnknownHostException();
            sum+=probe(host,addresses[0],port,network);
            if(SystemClock.elapsedRealtime()>=deadline)throw new SocketTimeoutException("ByeDPI: бюджет автоподбора");
        }
        return sum/hosts.size();
    }
    void watchHopExit(Runnable callback){
        Process watched=process;
        if(watched==null)throw new IllegalStateException("ByeDPI not running");
        Thread watcher=new Thread(()->{
            try{watched.waitFor();if(!cancelled.get())callback.run();}
            catch(InterruptedException e){Thread.currentThread().interrupt();}
        },"igla-byedpi-exit");
        watcher.setDaemon(true);watcher.start();
    }
    void closeHop(){
        cancel();stopProcess();
        ProtectBridge bridge=liveBridge;liveBridge=null;if(bridge!=null)bridge.close();
        watchdog.shutdownNow();
    }

    private int choosePort()throws IOException{
        try(ServerSocket s=new ServerSocket()){s.bind(new InetSocketAddress("127.0.0.1",0));return s.getLocalPort();}
    }
    private void start(Strategy strategy,int port,ProtectBridge bridge,Network n)throws IOException{
        check(n);
        ArrayList<String> cmd=new ArrayList<>(Arrays.asList(binary(context).getAbsolutePath(),
                "--ip","127.0.0.1","--port",Integer.toString(port),"--no-domain","--no-udp",
                "--max-conn","16","--protect-path",bridge.path.getAbsolutePath()));
        cmd.addAll(strategy.args);
        process=new ProcessBuilder(cmd).redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start();
        long until=SystemClock.elapsedRealtime()+2000;
        while(SystemClock.elapsedRealtime()<until){
            check(n);
            if(!process.isAlive())throw new IOException("ByeDPI завершился: "+process.exitValue());
            try(Socket test=new Socket()){
                test.connect(new InetSocketAddress("127.0.0.1",port),150);
                test.setSoTimeout(150);
                test.getOutputStream().write(new byte[]{5,1,0});
                if(test.getInputStream().read()==5&&test.getInputStream().read()==0&&process.isAlive())return;
            }catch(IOException ignored){}
            try{Thread.sleep(40);}catch(InterruptedException e){Thread.currentThread().interrupt();throw new InterruptedIOException();}
        }
        throw new IOException("Локальный SOCKS не отвечает");
    }
    private void stopProcess(){
        Process p=process;process=null;
        if(p!=null){
            p.destroyForcibly();
            try{p.waitFor(2,TimeUnit.SECONDS);}catch(InterruptedException e){Thread.currentThread().interrupt();}
        }
    }
    private static int readByte(InputStream in)throws IOException{
        int b=in.read();if(b<0)throw new EOFException();return b;
    }
    private static void drain(InputStream in,int count)throws IOException{for(int i=0;i<count;i++)readByte(in);}
    private long probe(String host,InetAddress address,int port,Network n)throws IOException{
        check(n);
        long begin=SystemClock.elapsedRealtime();
        try(Socket socket=new Socket()){
            probeSocket=socket;
            java.util.concurrent.ScheduledFuture<?> deadline=watchdog.schedule(()->{
                try{socket.close();}catch(IOException ignored){}
            },8,TimeUnit.SECONDS);
            try{
            socket.connect(new InetSocketAddress("127.0.0.1",port),TIMEOUT);
            socket.setSoTimeout(TIMEOUT);
            InputStream in=socket.getInputStream();OutputStream out=socket.getOutputStream();
            out.write(new byte[]{5,1,0});out.flush();
            if(readByte(in)!=5||readByte(in)!=0)throw new IOException("SOCKS authentication");
            byte[] ip=address.getAddress();
            out.write(new byte[]{5,1,0,(byte)(ip.length==4?1:4)});out.write(ip);out.write(new byte[]{1,(byte)187});out.flush();
            if(readByte(in)!=5||readByte(in)!=0||readByte(in)!=0)throw new IOException("SOCKS connect");
            int atyp=readByte(in);
            if(atyp==1)drain(in,4);else if(atyp==4)drain(in,16);else if(atyp==3)drain(in,readByte(in));else throw new IOException("SOCKS reply");
            drain(in,2);
            SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
            try(SSLSocket tls=(SSLSocket)factory.createSocket(socket,host,443,true)){
                tls.setSoTimeout(TIMEOUT);
                SSLParameters params=tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");params.setServerNames(Collections.singletonList(new SNIHostName(host)));
                tls.setSSLParameters(params);tls.startHandshake();
                check(n);
                tls.getOutputStream().write(("GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\nUser-Agent: igLA-VPN-Diagnostic\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                tls.getOutputStream().flush();
                ByteArrayOutputStream first=new ByteArrayOutputStream();InputStream response=tls.getInputStream();
                for(int i=0;i<256;i++){int b=readByte(response);if(b=='\n')break;first.write(b);}
                String status=first.toString("US-ASCII");
                if(!status.matches("HTTP/1\\.[01] [23][0-9]{2}( .*)?\\r?"))throw new IOException("HTTPS status");
                check(n);
                return SystemClock.elapsedRealtime()-begin;
            }
            }finally{deadline.cancel(false);}
        }finally{probeSocket=null;}
    }
    List<ByeDpiStrategySelector.Result> run(List<Strategy> strategies,List<String> hosts,Consumer<String> progress)throws IOException{
        try{return scan(strategies,hosts,progress);}
        finally{stopProcess();watchdog.shutdownNow();}
    }
    private List<ByeDpiStrategySelector.Result> scan(List<Strategy> strategies,List<String> hosts,Consumer<String> progress)throws IOException{
        if(!available(context))throw new IOException("Нативный ByeDPI отсутствует");
        Network n=ordinary();check(n);
        Map<String,InetAddress> resolved=new LinkedHashMap<>();
        for(String host:hosts){
            check(n);
            try{
                InetAddress[] addresses=n.getAllByName(host);
                if(addresses.length>0)resolved.put(host,addresses[0]);
            }catch(UnknownHostException ignored){}
        }
        List<ByeDpiStrategySelector.Result> results=new ArrayList<>();
        for(Strategy strategy:strategies){
            check(n);
            int hits=0;long totalMs=0;
            try(ProtectBridge bridge=new ProtectBridge(n)){
                int port=choosePort();
                try{
                    progress.accept("Проверка: "+strategy.name);
                    start(strategy,port,bridge,n);
                    for(String host:hosts){
                        check(n);
                        InetAddress target=resolved.get(host);
                        if(target==null){progress.accept(strategy.name+" · "+host+" · DNS");continue;}
                        try{long ms=probe(host,target,port,n);hits++;totalMs+=ms;
                            progress.accept(strategy.name+" · "+host+" · "+ms+" мс");
                        }catch(IOException failure){check(n);progress.accept(strategy.name+" · "+host+" · FAIL");}
                    }
                }catch(IOException failure){check(n);progress.accept(strategy.name+" · "+failure.getMessage());}
                finally{stopProcess();}
            }
            results.add(new ByeDpiStrategySelector.Result(strategy.name,hits,hosts.size(),hits==0?Long.MAX_VALUE:totalMs/hits));
        }
        check(n);
        return ByeDpiStrategySelector.rank(results);
    }
}
