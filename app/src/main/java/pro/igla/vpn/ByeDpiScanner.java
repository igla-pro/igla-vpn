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

/** Foreground diagnostics and a service-owned SOCKS entry (optional UDP relay). */
final class ByeDpiScanner {
    static final String DEFAULT_STRATEGIES = "Без модификации|\nSplit|--split 1\nSplit SNI|--split 1+s\nTLS record|--tlsrec 1+s\nDisorder|--disorder 1";
    static final String DEFAULT_HOSTS = "www.youtube.com\n discord.com\n www.google.com";
    private static final int TIMEOUT=5000;
    private final Context context;
    private final TunnelService vpnService;
    private volatile ProtectBridge liveBridge;
    private volatile int livePort;
    private volatile Strategy activeStrategy;
    private boolean subscriptionHop;
    private final AtomicBoolean cancelled=new AtomicBoolean();
    private volatile Process process;
    private final StringBuilder nativeOutput=new StringBuilder();
    private String nativeDetails(){synchronized(nativeOutput){return nativeOutput.toString().trim();}}
    private void captureNative(Process p){
        Thread reader=new Thread(()->{try(InputStream in=p.getInputStream()){
            byte[] bytes=new byte[1024];int count;
            while((count=in.read(bytes))!=-1){synchronized(nativeOutput){nativeOutput.append(new String(bytes,0,count,StandardCharsets.UTF_8));if(nativeOutput.length()>8192)nativeOutput.delete(0,nativeOutput.length()-8192);}}
        }catch(IOException ignored){}},"igla-byedpi-output");reader.setDaemon(true);reader.start();
    }
    private volatile ProtectBridge diagnosticBridge;
    private volatile Socket probeSocket;
    private volatile DatagramSocket probeDatagram;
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
        DatagramSocket udp=probeDatagram;if(udp!=null)udp.close();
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
        aliases.put("-o","--oob");aliases.put("-q","--disoob");aliases.put("-a","--udp-fake");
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
                    boolean valid="--udp-fake".equals(flag)?value.matches("0|[1-9]|1[0-9]|20"):
                        Arrays.asList("--split","--disorder","--tlsrec","--oob","--disoob").contains(flag)
                            &&value.matches("[0-9]{1,3}(\\+[shn][em]?)?");
                    if(!valid)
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
        if(app.state!=IglaApp.State.IDLE&&!(subscriptionHop&&app.state==IglaApp.State.IMPORTING&&app.importing))throw new IOException("VPN запущен");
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
        volatile String lastFailure;
        volatile String trace="IPC: awaiting request";
        final ConnectionLatencyStats timings=new ConnectionLatencyStats();
        final java.util.concurrent.atomic.AtomicLong requests=new java.util.concurrent.atomic.AtomicLong();
        final java.util.concurrent.atomic.AtomicLong acknowledgements=new java.util.concurrent.atomic.AtomicLong();
        final java.util.concurrent.atomic.AtomicLong failures=new java.util.concurrent.atomic.AtomicLong();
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
                try{accepted=server.accept();}catch(IOException|RuntimeException failure){if(!closed)lastFailure="IPC accept: "+describe(failure);return;}
                long requestId=requests.incrementAndGet();
                android.util.Log.d("IglaByeDpi","IPC request="+requestId+" network="+network);
                long ipcStart=System.nanoTime();
                boolean acked=false;
                try(LocalSocket peer=accepted){
                    peer.setSoTimeout(800);
                    if(peer.getPeerCredentials().getUid()!=android.os.Process.myUid()){lastFailure="IPC: UID mismatch";continue;}
                    trace="IPC: accepted, UID OK";
                    int value=peer.getInputStream().read();
                    FileDescriptor[] fds=peer.getAncillaryFileDescriptors();
                    trace="IPC: byte="+value+" FD count="+(fds==null?0:fds.length);
                    try{
                        if(value!='1'||fds==null||fds.length!=1){lastFailure="IPC: invalid SCM_RIGHTS request";continue;}
                        check(network);
                        trace+="; network OK";
                        long protectStart=System.nanoTime();
                        if(vpnService!=null){
                            try(android.os.ParcelFileDescriptor copy=android.os.ParcelFileDescriptor.dup(fds[0])){
                                if(!vpnService.protect(copy.getFd()))throw new IOException("VPN socket protection failed");
                            }
                        }
                        trace+="; protect "+(vpnService==null?"not required":"OK");
                        long protectNs=System.nanoTime()-protectStart;
                        long bindStart=System.nanoTime();
                        network.bindSocket(fds[0]);
                        long bindNs=System.nanoTime()-bindStart;
                        trace+="; bind OK";
                        peer.getOutputStream().write(1);
                        peer.getOutputStream().flush();
                        timings.record(protectNs,bindNs,System.nanoTime()-ipcStart);
                        acknowledgements.incrementAndGet();
                        acked=true;
                        trace+="; ACK sent";
                    }finally{
                        if(fds!=null)for(FileDescriptor fd:fds)try{Os.close(fd);}catch(Exception ignored){}
                    }
                }catch(IOException|RuntimeException e){if(closed)return;lastFailure="IPC protect/bind: "+describe(e);}
                finally {if(!acked&&!closed)failures.incrementAndGet();
                    android.util.Log.d("IglaByeDpi","IPC request="+requestId+" ack="+acked+" trace="+trace+(acked?"":" error="+lastFailure));}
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
        return openHop(strategy,network,false);
    }
    int openHop(Strategy strategy,Network network,boolean udp)throws IOException{
        if(vpnService==null||!available(context))throw new IOException("ByeDPI недоступен");
        return openBoundHop(strategy,network,udp);
    }
    /** A short-lived SOCKS hop for an ordinary-network subscription import only. */
    Network subscriptionNetwork(Network preferred)throws IOException{
        if(vpnService!=null)throw new IOException("ByeDPI: требуется обычная сеть");
        subscriptionHop=true;Network active=ordinary();check(active);
        if(preferred!=null&&!preferred.equals(active))throw new IOException("Сеть изменилась");
        return active;
    }
    int openSubscriptionHop(Strategy strategy,Network network)throws IOException{
        if(vpnService!=null||!subscriptionHop||!available(context))throw new IOException("ByeDPI недоступен");
        return openBoundHop(strategy,network,false);
    }
    private int openBoundHop(Strategy strategy,Network network,boolean udp)throws IOException{
        check(network);
        try{
            liveBridge=new ProtectBridge(network);
            int port=choosePort();
            start(strategy,port,liveBridge,network,udp);
            livePort=port;
            if(udp)verifyUdpAssociation(port,network);
            return port;
        }catch(IOException|RuntimeException failure){closeHop();throw failure;}
    }
    /** Verify UDP ASSOCIATE and the protected datagram FD before granting a live TUN.
     * A SOCKS success reply is not a real UDP traffic measurement. */
    private void verifyUdpAssociation(int port,Network network)throws IOException{
        try(Socket socket=new Socket()){
            probeSocket=socket;
            openUdpAssociation(socket,port,network);
        }finally{probeSocket=null;}
    }
    private InetSocketAddress openUdpAssociation(Socket socket,int port,Network network)throws IOException{
        check(network);
        ProtectBridge bridge=liveBridge;
        if(bridge==null)throw new IOException("ByeDPI UDP: IPC отсутствует");
        long before=bridge.acknowledgements.get(), failures=bridge.failures.get();
        socket.connect(new InetSocketAddress("127.0.0.1",port),2000);
        socket.setSoTimeout(2000);
        InputStream in=socket.getInputStream();OutputStream out=socket.getOutputStream();
        out.write(new byte[]{5,1,0});out.flush();
        if(readByte(in)!=5||readByte(in)!=0)throw new IOException("ByeDPI UDP: SOCKS auth");
        // RFC 1928: unspecified client address and port for UDP ASSOCIATE.
        out.write(new byte[]{5,3,0,1,0,0,0,0,0,0});out.flush();
        if(readByte(in)!=5)throw new IOException("ByeDPI UDP: SOCKS version");
        int reply=readByte(in);
        if(reply!=0)throw new IOException("ByeDPI UDP: ASSOCIATE REP="+reply);
        if(readByte(in)!=0||readByte(in)!=1)throw new IOException("ByeDPI UDP: relay address");
        byte[] addr=new byte[4];
        for(int i=0;i<addr.length;i++)addr[i]=(byte)readByte(in);
        int relayPort=(readByte(in)<<8)|readByte(in);
        if(!InetAddress.getByAddress(addr).isLoopbackAddress()||relayPort==0)
            throw new IOException("ByeDPI UDP: relay is not local");
        // Native remote_sock() requests SCM_RIGHTS protection before replying.
        long until=SystemClock.elapsedRealtime()+500;
        while(bridge.acknowledgements.get()<=before&&SystemClock.elapsedRealtime()<until){
            check(network);
            try{Thread.sleep(10);}catch(InterruptedException e){Thread.currentThread().interrupt();throw new InterruptedIOException();}
        }
        if(bridge.acknowledgements.get()<=before||bridge.failures.get()!=failures)
            throw new IOException("ByeDPI UDP: protect/bind not confirmed");
        check(network);
        return new InetSocketAddress(InetAddress.getByAddress(addr),relayPort);
    }
    /** SOCKS5 UDP request and transaction-matched STUN response, without a TUN.
     * Only this IPv4 STUN endpoint is verified, never arbitrary UDP apps. */
    long verifyUdpStun(int port,Network network,InetAddress endpoint)throws IOException{
        return verifyUdpStun(port,network,endpoint,19302);
    }
    private long verifyUdpStun(int port,Network network,InetAddress endpoint,int stunPort)throws IOException{
        if(!(endpoint instanceof Inet4Address))throw new IOException("ByeDPI UDP: требуется IPv4 STUN");
        byte[] address=endpoint.getAddress();
        byte[] request=new byte[30]; // SOCKS5 10-byte IPv4 header + STUN Binding Request
        request[3]=1;System.arraycopy(address,0,request,4,4);
        request[8]=(byte)(stunPort>>>8);request[9]=(byte)stunPort;
        request[11]=1;request[14]=0x21;request[15]=0x12;request[16]=(byte)0xa4;request[17]=0x42;
        byte[] transaction=new byte[12];new java.security.SecureRandom().nextBytes(transaction);
        System.arraycopy(transaction,0,request,18,12);
        try(Socket control=new Socket();DatagramSocket udp=new DatagramSocket(null)){
            probeSocket=control;probeDatagram=udp;
            InetSocketAddress relay=openUdpAssociation(control,port,network);
            udp.bind(new InetSocketAddress("127.0.0.1",0));udp.connect(relay);udp.setSoTimeout(1800);
            check(network);long start=SystemClock.elapsedRealtime();
            udp.send(new DatagramPacket(request,request.length));
            byte[] reply=new byte[2048];DatagramPacket packet=new DatagramPacket(reply,reply.length);
            udp.receive(packet);int length=packet.getLength();
            if(length<30||reply[0]!=0||reply[1]!=0||reply[2]!=0||reply[3]!=1||
                !Arrays.equals(address,Arrays.copyOfRange(reply,4,8))||
                (((reply[8]&255)<<8)|(reply[9]&255))!=stunPort||reply[10]!=1||reply[11]!=1||
                reply[14]!=0x21||reply[15]!=0x12||reply[16]!=(byte)0xa4||reply[17]!=0x42||
                !Arrays.equals(transaction,Arrays.copyOfRange(reply,18,30))||
                (((reply[12]&255)<<8)|(reply[13]&255))!=length-30||(length-30)%4!=0)
                throw new IOException("ByeDPI UDP: некорректный ответ SOCKS/STUN");
            check(network);return Math.max(1,SystemClock.elapsedRealtime()-start);
        }finally{probeSocket=null;probeDatagram=null;}
    }
    private long directStun(Network network,InetAddress endpoint,int port)throws IOException{
        byte[] request=new byte[20];request[1]=1;request[4]=0x21;request[5]=0x12;
        request[6]=(byte)0xa4;request[7]=0x42;
        byte[] tx=new byte[12];new java.security.SecureRandom().nextBytes(tx);
        System.arraycopy(tx,0,request,8,12);
        try(DatagramSocket udp=new DatagramSocket(null)){
            probeDatagram=udp;check(network);network.bindSocket(udp);
            udp.connect(endpoint,port);udp.setSoTimeout(1800);
            long started=SystemClock.elapsedRealtime();
            udp.send(new DatagramPacket(request,request.length));
            byte[] reply=new byte[2048];DatagramPacket packet=new DatagramPacket(reply,reply.length);
            udp.receive(packet);int len=packet.getLength();
            if(len<20||reply[0]!=1||reply[1]!=1||
                !Arrays.equals(Arrays.copyOfRange(request,4,20),Arrays.copyOfRange(reply,4,20))||
                (((reply[2]&255)<<8)|(reply[3]&255))!=len-20||(len-20)%4!=0)
                throw new IOException("Некорректный ответ STUN");
            check(network);return Math.max(1,SystemClock.elapsedRealtime()-started);
        }finally{probeDatagram=null;}
    }
    private boolean stunPair(Network network,InetAddress endpoint,int port,int local)throws IOException{
        boolean success=true;
        for(int i=0;i<2;i++){
            check(network);
            try{if(local==0)directStun(network,endpoint,port);else verifyUdpStun(local,network,endpoint,port);}
            catch(IOException e){check(network);success=false;}
        }
        return success;
    }
    /** Explicit STUN endpoints only: no inference from HTTPS and no VPN fallback. */
    List<UdpRouteEvidence.Row> discoverUdp(List<String> endpoints,String fingerprint,Consumer<String> progress)throws IOException{
        List<UdpRouteEvidence.Row> rows=new ArrayList<>();
        try{
            if(vpnService!=null)throw new IOException("Отключите VPN");
            Network network=ordinary();check(network);
            for(String target:endpoints){
                check(network);progress.accept("STUN · "+target+" · Direct");
                int colon=target.lastIndexOf(':');String host=target.substring(0,colon);int port=Integer.parseInt(target.substring(colon+1));
                InetAddress endpoint=null;
                try{for(InetAddress ip:network.getAllByName(host))if(ip instanceof Inet4Address&&publicTarget(ip)){endpoint=ip;break;}}
                catch(UnknownHostException ignored){}
                UdpRouteEvidence.Row row=new UdpRouteEvidence.Row(target,endpoint==null?"":endpoint.getHostAddress()+":"+port);
                rows.add(row);
                if(endpoint==null)continue;
                if(stunPair(network,endpoint,port,0)){row.direct=true;continue;}
                if(!available(context))continue;
                try(ProtectBridge bridge=new ProtectBridge(network)){
                    liveBridge=bridge;
                    for(int count:new int[]{0,1,2,4,8,16,20}){
                        check(network);progress.accept("STUN · "+target+" · "+ByeDpiUdpStrategy.label(count));
                        int local=choosePort();
                        try{
                            Strategy strategy=new Strategy(ByeDpiUdpStrategy.label(count),count==0?Collections.emptyList():Arrays.asList("--udp-fake",Integer.toString(count)));
                            start(strategy,local,bridge,network,true);
                            if(stunPair(network,endpoint,port,local)){row.fake=count;break;}
                        }catch(IOException failure){check(network);}
                        finally{stopProcess();}
                    }
                }finally{liveBridge=null;}
                // Recheck Direct before proposing a modified path.
                if(row.fake>=0&&stunPair(network,endpoint,port,0)){row.direct=true;row.fake=-1;}
            }
            check(network);
            if(!ScanNetwork.matches(fingerprint,ScanNetwork.current(context)))throw new IOException("Сеть изменилась");
            return rows;
        }finally{stopProcess();liveBridge=null;watchdog.shutdownNow();}
    }
    long verifyOpenHop(List<String> hosts,int port,Network network)throws IOException{
        return verifyOpenHop(hosts,port,network,Long.MAX_VALUE);
    }
    long verifyOpenHop(List<String> hosts,int port,Network network,long deadline)throws IOException{
        long sum=0;
        for(String host:hosts){
            check(network);
            if(SystemClock.elapsedRealtime()>=deadline)throw new SocketTimeoutException("ByeDPI: бюджет автоподбора");
            List<InetAddress> addresses=diagnosticAddresses(network.getAllByName(host));
            if(addresses.isEmpty())throw new UnknownHostException(host);
            IOException last=null;
            boolean passed=false;
            for(InetAddress address:addresses){
                check(network);
                if(SystemClock.elapsedRealtime()>=deadline)throw new SocketTimeoutException("ByeDPI: бюджет автоподбора");
                try{sum+=probe(host,address,port,network);passed=true;break;}
                catch(IOException failure){check(network);last=failure;}
            }
            if(!passed){try{sum+=probe(host,addresses.get(0),port,network,true);passed=true;}catch(IOException failure){check(network);last=new IOException("Domain fallback: "+failure.getMessage()+"; IP: "+(last==null?"none":last.getMessage()),failure);}}
            if(!passed)throw new IOException(host+": "+(last==null?"HTTPS failed":last.getMessage()),last);
            if(SystemClock.elapsedRealtime()>=deadline)throw new SocketTimeoutException("ByeDPI: бюджет автоподбора");
        }
        return sum/hosts.size();
    }
    void requireUnderlyingNetwork(Network network)throws IOException{
        ProtectBridge bridge=liveBridge;
        if(bridge==null||bridge.closed||!bridge.network.equals(network)||!isHopRunning())
            throw new IOException("ByeDPI: исходная сеть или прокси изменились");
        check(network);
    }
    boolean isHopRunning(){
        Process running=process;
        return !cancelled.get()&&running!=null&&running.isAlive();
    }
    /** No remote request: inspect the live SOCKS handshake and IPC counters. */
    String strategyDiagnostic(){
        Strategy strategy=activeStrategy;
        if(strategy==null)return "Стратегия не запущена";
        List<String> shown=new ArrayList<>();boolean sni=false;
        for(String arg:strategy.args){
            shown.add(sni?"[SNI задан]":arg);
            sni="-n".equals(arg)||"--fake-sni".equals(arg);
        }
        return strategy.name+" · "+(shown.isEmpty()?"без модификаций":String.join(" ",shown));
    }
    ConnectionLatencyStats.Snapshot latencySnapshot(){
        ProtectBridge bridge=liveBridge;return bridge==null?new ConnectionLatencyStats().snapshot():bridge.timings.snapshot();
    }
    String endpointDiagnostic(ChainSettings.Endpoint endpoint,Network network){
        return endpointDiagnostic(endpoint,network,false);
    }
    String endpointDiagnostic(ChainSettings.Endpoint endpoint,Network network,boolean detailed){
        long started=SystemClock.elapsedRealtime();
        if(livePort<=0||endpoint.port<1||endpoint.port>65535)return "SOCKS endpoint: не запущен";
        try(Socket socket=new Socket()){
            return ProbeDeadline.run(()->{
                check(network);
                socket.connect(new InetSocketAddress("127.0.0.1",livePort),900);
                long local=SystemClock.elapsedRealtime()-started;
                socket.setSoTimeout(900);
                InputStream in=socket.getInputStream();OutputStream out=socket.getOutputStream();
                out.write(new byte[]{5,1,0});out.flush();
                if(readByte(in)!=5||readByte(in)!=0)throw new IOException("SOCKS authentication");
                long auth=SystemClock.elapsedRealtime()-started-local;
                String host=endpoint.host;
                if(host.startsWith("[")&&host.endsWith("]"))host=host.substring(1,host.length()-1);
                ByteArrayOutputStream request=new ByteArrayOutputStream();
                if(host.matches("[0-9.]+")||host.contains(":")){
                    byte[] ip=InetAddress.getByName(host).getAddress();
                    request.write(new byte[]{5,1,0,(byte)(ip.length==4?1:4)});request.write(ip);
                }else{
                    byte[] name=IDN.toASCII(host,IDN.USE_STD3_ASCII_RULES).getBytes(StandardCharsets.US_ASCII);
                    if(name.length==0||name.length>253)throw new IOException("invalid hostname");
                    request.write(new byte[]{5,1,0,3,(byte)name.length});request.write(name);
                }
                request.write(new byte[]{(byte)(endpoint.port>>8),(byte)endpoint.port});
                long connectStart=SystemClock.elapsedRealtime();
                out.write(request.toByteArray());out.flush();
                if(readByte(in)!=5)throw new IOException("Invalid SOCKS response");
                int rep=readByte(in);
                if(readByte(in)!=0)throw new IOException("Invalid SOCKS response");
                if(rep!=0)return "SOCKS endpoint: REP="+rep;
                int atyp=readByte(in);
                if(atyp==1)drain(in,4);else if(atyp==4)drain(in,16);else if(atyp==3)drain(in,readByte(in));else throw new IOException("SOCKS reply");
                drain(in,2);
                long connect=SystemClock.elapsedRealtime()-connectStart;
                return "SOCKS endpoint: CONNECT OK · TCP, не VPN/TLS · "+(SystemClock.elapsedRealtime()-started)+" мс"
                    +(detailed?"\nLoopback TCP "+local+" мс · SOCKS greeting "+auth+" мс · CONNECT к VPN-серверу "+connect+" мс (DNS/IPC/TCP суммарно)":"");
            },1200,()->cancelled.get(),()->{try{socket.close();}catch(IOException ignored){}});
        }catch(Exception failure){return "SOCKS endpoint: "+Checks.reason(failure)+" · "+(SystemClock.elapsedRealtime()-started)+" мс";}
    }
    String liveDiagnostic(){
        ProtectBridge bridge=liveBridge;
        String socks="stopped";
        if(isHopRunning()&&livePort>0){
            try(Socket socket=new Socket()){
                socket.connect(new InetSocketAddress("127.0.0.1",livePort),700);
                socks="TCP OK; greeting pending";
                socket.setSoTimeout(700);
                socket.getOutputStream().write(new byte[]{5,1,0});
                socks=socket.getInputStream().read()==5&&socket.getInputStream().read()==0?"OK":"invalid reply";
            }catch(IOException failure){socks=socks+"; "+failure.getClass().getSimpleName();}
        }
        return "SOCKS="+socks+(bridge==null?" · IPC unavailable":
            " · IPC requests="+bridge.requests.get()+" ACK="+bridge.acknowledgements.get()+
            " failures="+bridge.failures.get()+" · bridge="+(bridge.thread.isAlive()?"alive":"stopped")+
            " · "+bridge.trace);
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
        livePort=0;cancel();stopProcess();
        ProtectBridge bridge=liveBridge;liveBridge=null;if(bridge!=null)bridge.close();
        watchdog.shutdownNow();
    }

    /** Startup/CLI acceptance only, no connection to a remote site. Each
     * test uses a fresh process and a loopback SOCKS greeting. */
    String checkNativeCatalog(Consumer<String> progress)throws IOException{
        if(!available(context))throw new IOException("ByeDPI недоступен");
        Network network=ordinary();check(network);
        List<ByeDpiPresets.Entry> entries=ByeDpiPresets.external(ByeDpiPresets.BUNDLED);
        int passed=0,failed=0;
        StringBuilder issues=new StringBuilder();
        try(ProtectBridge bridge=new ProtectBridge(network)){
            for(int i=0;i<entries.size();i++){
                check(network);
                ByeDpiPresets.Entry entry=entries.get(i);
                progress.accept("Проверка запуска "+(i+1)+"/"+entries.size()+" · "+entry.name);
                try{
                    Strategy strategy=ByeDpiPresets.nativeProbe(entry);
                    start(strategy,choosePort(),bridge,network);
                    passed++;
                }catch(IOException|IllegalArgumentException failure){
                    check(network);failed++;
                    issues.append(entry.name).append(" · ").append(failure instanceof IllegalArgumentException?failure.getMessage():
                        "ядро не приняло параметры / SOCKS не готов").append("\n");
                }finally{stopProcess();}
            }
        }finally{stopProcess();watchdog.shutdownNow();}
        return "Проверка запуска ciadpi · без сетевого трафика\nПринято: "+passed+" · отказ: "+failed+"\n"+issues;
    }

    private int choosePort()throws IOException{
        try(ServerSocket s=new ServerSocket()){s.bind(new InetSocketAddress("127.0.0.1",0));return s.getLocalPort();}
    }
    private void start(Strategy strategy,int port,ProtectBridge bridge,Network n)throws IOException{
        start(strategy,port,bridge,n,false);
    }
    private void start(Strategy strategy,int port,ProtectBridge bridge,Network n,boolean udp)throws IOException{
        check(n);
        diagnosticBridge=bridge;
        ArrayList<String> cmd=new ArrayList<>(Arrays.asList(binary(context).getAbsolutePath(),
                "--ip","127.0.0.1","--port",Integer.toString(port),
                "--max-conn",vpnService==null?"16":"64","--protect-path",bridge.path.getAbsolutePath()));
        if(!udp)cmd.add("--no-udp");
        if(strategy.args.contains("{sni}"))throw new IOException("ByeDPI: SNI не подставлен");
        activeStrategy=strategy;
        cmd.addAll(strategy.args);
        synchronized(nativeOutput){nativeOutput.setLength(0);}
        process=new ProcessBuilder(cmd).redirectErrorStream(true).start();
        captureNative(process);
        long until=SystemClock.elapsedRealtime()+2000;
        while(SystemClock.elapsedRealtime()<until){
            check(n);
            if(!process.isAlive())throw new IOException("ByeDPI завершился: "+process.exitValue()+" · native: "+nativeDetails());
            try(Socket test=new Socket()){
                test.connect(new InetSocketAddress("127.0.0.1",port),150);
                test.setSoTimeout(150);
                test.getOutputStream().write(new byte[]{5,1,0});
                if(test.getInputStream().read()==5&&test.getInputStream().read()==0&&process.isAlive())return;
            }catch(IOException ignored){}
            try{Thread.sleep(40);}catch(InterruptedException e){Thread.currentThread().interrupt();throw new InterruptedIOException();}
        }
        throw new IOException("Локальный SOCKS не отвечает · port="+port+" · native: "+nativeDetails());
    }
    private void stopProcess(){
        Process p=process;process=null;
        if(p!=null){
            p.destroyForcibly();
            try{p.waitFor(2,TimeUnit.SECONDS);}catch(InterruptedException e){Thread.currentThread().interrupt();}
        }
    }
    private static String hex(byte[] bytes){StringBuilder b=new StringBuilder();for(byte v:bytes)b.append(String.format(Locale.ROOT,"%02x ",v&255));return b.toString().trim();}
    private static int readByte(InputStream in)throws IOException{
        int b=in.read();if(b<0)throw new EOFException();return b;
    }
    private static void drain(InputStream in,int count)throws IOException{for(int i=0;i<count;i++)readByte(in);}
    private static String describe(Throwable failure){
        StringBuilder out=new StringBuilder();
        for(Throwable cause=failure;cause!=null&&out.length()<4096;cause=cause.getCause()){
            if(out.length()>0)out.append(" <- ");
            out.append(cause.getClass().getSimpleName()).append(": ").append(String.valueOf(cause.getMessage()));
            if(cause.getCause()==cause)break;
        }
        return out.toString();
    }
    private long probe(String host,InetAddress address,int port,Network n)throws IOException{
        return probe(host,address,port,n,false);
    }
    private long probe(String host,InetAddress address,int port,Network n,boolean domain)throws IOException{
        check(n);
        long begin=SystemClock.elapsedRealtime();
        String stage=port==0?"TCP direct":"SOCKS listener";
        ByteArrayOutputStream rx=new ByteArrayOutputStream();
        String tx="";
        try(Socket socket=new Socket()){
            probeSocket=socket;
            java.util.concurrent.ScheduledFuture<?> deadline=watchdog.schedule(()->{
                try{socket.close();}catch(IOException ignored){}
            },8,TimeUnit.SECONDS);
            try{
            socket.setSoTimeout(TIMEOUT);
            if(port==0){
                stage="TCP direct bind";
                n.bindSocket(socket);
                stage="TCP direct connect";
                socket.connect(new InetSocketAddress(address,443),TIMEOUT);
            }else{
            socket.connect(new InetSocketAddress("127.0.0.1",port),TIMEOUT);
            stage="SOCKS greeting";
            InputStream in=socket.getInputStream();OutputStream out=socket.getOutputStream();
            out.write(new byte[]{5,1,0});out.flush();
            if(readByte(in)!=5||readByte(in)!=0)throw new IOException("SOCKS authentication");
            stage="SOCKS CONNECT";
            byte[] ip=address.getAddress();
            ByteArrayOutputStream request=new ByteArrayOutputStream();
            if(domain){byte[] name=host.getBytes(StandardCharsets.US_ASCII);request.write(new byte[]{5,1,0,3,(byte)name.length});request.write(name);}
            else{request.write(new byte[]{5,1,0,(byte)(ip.length==4?1:4)});request.write(ip);}
            request.write(new byte[]{1,(byte)187});
            byte[] packet=request.toByteArray();tx=hex(packet);out.write(packet);out.flush();
            InputStream traced=new FilterInputStream(in){@Override public int read()throws IOException{int b=super.read();if(b>=0)rx.write(b);return b;}};
            in=traced;
            int version=readByte(in),reply=readByte(in),reserved=readByte(in);
            if(version!=5||reserved!=0)throw new IOException("Invalid SOCKS response");
            if(reply!=0)throw new IOException("SOCKS REP="+reply);
            int atyp=readByte(in);
            if(atyp==1)drain(in,4);else if(atyp==4)drain(in,16);else if(atyp==3)drain(in,readByte(in));else throw new IOException("SOCKS reply");
            drain(in,2);
            }
            stage="TLS";
            SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
            try(SSLSocket tls=(SSLSocket)factory.createSocket(socket,host,443,true)){
                tls.setSoTimeout(TIMEOUT);
                SSLParameters params=tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");params.setServerNames(Collections.singletonList(new SNIHostName(host)));
                tls.setSSLParameters(params);tls.startHandshake();
                check(n);
                stage="HTTP";
                tls.getOutputStream().write(("GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\nUser-Agent: igLA-VPN-Diagnostic\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                tls.getOutputStream().flush();
                ByteArrayOutputStream first=new ByteArrayOutputStream();InputStream response=tls.getInputStream();
                for(int i=0;i<256;i++){int b=readByte(response);if(b=='\n')break;first.write(b);}
                String status=first.toString("US-ASCII");
                if(!status.matches("HTTP/1\\.[01] [23][0-9]{2}( .*)?\\r?"))throw new IOException(status.trim());
                check(n);
                return SystemClock.elapsedRealtime()-begin;
            }
            }finally{deadline.cancel(false);}
        }catch(IOException|RuntimeException failure){
            check(n);
            ProtectBridge bridge=diagnosticBridge;Process p=process;
            String details=port==0?"":" · target="+(domain?host:address.getHostAddress())+" · TX="+tx+" · RX="+hex(rx.toByteArray())+" · process="+(p==null?"absent":p.isAlive()?"alive":"exit "+p.exitValue())+" · "+(bridge==null?"IPC absent":bridge.trace+"; failure="+bridge.lastFailure)+" · native="+nativeDetails();
            throw new IOException(stage+" / "+describe(failure)+details,failure);
        }finally{probeSocket=null;}
    }
    List<ByeDpiStrategySelector.Result> run(List<Strategy> strategies,List<String> hosts,Consumer<String> progress)throws IOException{
        try{return scan(strategies,hosts,progress);}
        finally{stopProcess();watchdog.shutdownNow();}
    }
    private static List<InetAddress> diagnosticAddresses(InetAddress[] addresses){
        // Try one IPv4 and one IPv6, in that order, so a broken IPv6 route
        // cannot make all strategies fail solely due to DNS answer ordering.
        List<InetAddress> result=new ArrayList<>();
        for(InetAddress address:addresses)if(address instanceof Inet4Address){result.add(address);break;}
        for(InetAddress address:addresses)if(address instanceof Inet6Address){result.add(address);break;}
        return result;
    }
    private long diagnoseHost(String label,String host,List<InetAddress> addresses,int port,Network n,
                              ProtectBridge bridge,Consumer<String> progress)throws IOException{
        if(addresses==null||addresses.isEmpty()){
            progress.accept(label+" · "+host+" · DNS: нет адресов");
            return -1;
        }
        long best=-1;
        for(InetAddress target:addresses){
            check(n);
            String family=target instanceof Inet4Address?"IPv4":"IPv6";
            try{
                if(bridge!=null)bridge.lastFailure=null;
                long ms=probe(host,target,port,n);
                progress.accept(label+" · "+host+" · "+family+" · HTTPS OK · "+ms+" мс");
                if(port==0)return ms;
                if(best<0||ms<best)best=ms;
            }catch(IOException failure){
                check(n);
                String ipc=bridge==null?null:bridge.lastFailure;
                progress.accept(label+" · "+host+" · "+family+" · "+failure.getMessage()+
                        (ipc==null?"":" · "+ipc));
            }
        }
        if(port!=0){
            try{long ms=probe(host,addresses.get(0),port,n,true);progress.accept(label+" · "+host+" · DOMAIN · HTTPS OK · "+ms+" мс");if(best<0||ms<best)best=ms;}
            catch(IOException failure){check(n);progress.accept(label+" · "+host+" · DOMAIN · "+failure.getMessage());}
        }
        return best;
    }
    private ByeDpiStrategySelector.Result diagnoseStrategy(Strategy strategy,List<String> hosts,
            Map<String,List<InetAddress>> resolved,Network n,Consumer<String> progress)throws IOException{
        check(n);
        int hits=0;long totalMs=0;
        progress.accept("Проверка: "+strategy.name);
        try(ProtectBridge bridge=new ProtectBridge(n)){
            int port=choosePort();
            try{
                progress.accept(strategy.name+" · IPC listener OK · port="+port);
                start(strategy,port,bridge,n);
                progress.accept(strategy.name+" · native + SOCKS greeting OK");
                for(String host:hosts){
                    long ms=diagnoseHost(strategy.name,host,resolved.get(host),port,n,bridge,progress);
                    if(ms>=0){hits++;totalMs+=ms;}
                }
            }finally{stopProcess();String output=nativeDetails();if(!output.isEmpty())progress.accept(strategy.name+" · native output: "+output);}
        }catch(IOException|RuntimeException failure){
            check(n);
            progress.accept(strategy.name+" · запуск/IPC: "+describe(failure));
        }
        return new ByeDpiStrategySelector.Result(strategy.name,hits,hosts.size(),hits==0?Long.MAX_VALUE:totalMs/hits);
    }
    // Country tests use the same resolved public IP for all controls and
    // candidates. No remote DNS through SOCKS and no certificate bypass.
    private static boolean publicTarget(InetAddress ip){
        byte[] b=ip.getAddress();
        if(ip.isAnyLocalAddress()||ip.isLoopbackAddress()||ip.isLinkLocalAddress()||ip.isSiteLocalAddress()||ip.isMulticastAddress())return false;
        if(b.length==16)return (b[0]&0xe0)==0x20;
        int a=b[0]&255,c=b[1]&255;
        return a!=0&&a!=127&&a<224&&!(a==100&&c>=64&&c<=127)&&!(a==198&&(c==18||c==19));
    }
    private long countryProbe(String host,InetAddress ip,int port,Network n)throws IOException{
        try{return probe(host,ip,port,n);}
        catch(IOException e){check(n);return -1;}
    }
    private Map<String,Long> countryHop(Strategy strategy,Map<String,InetAddress> targets,Network n)throws IOException{
        Map<String,Long> successes=new LinkedHashMap<>();
        boolean template=strategy.args.contains("{sni}");
        try(ProtectBridge bridge=new ProtectBridge(n)){
            int port=choosePort();
            try{
                if(!template)start(strategy,port,bridge,n);
                for(Map.Entry<String,InetAddress> entry:targets.entrySet()){
                    check(n);
                    if(template)start(ByeDpiPresets.resolve(strategy,entry.getKey()),port,bridge,n);
                    try{
                        long ms=countryProbe(entry.getKey(),entry.getValue(),port,n);
                        if(ms>=0)successes.put(entry.getKey(),ms);
                    }finally{if(template)stopProcess();}
                }
            }finally{stopProcess();}
        }
        return successes;
    }
    String runCountry(String country,String fingerprint,boolean refresh,Consumer<String> progress)throws IOException{
        return runCountry(country,fingerprint,refresh,progress,null);
    }
    private String finishCountryEvidence(android.content.SharedPreferences prefs,String country,String fingerprint,Network network,Map<String,CountryRouteEvidence.Row> observed,String summary)throws IOException{
        check(network);if(!ScanNetwork.matches(fingerprint,ScanNetwork.current(context)))throw new IOException("Сеть изменилась");
        try{CountryRouteEvidence.save(prefs,country,fingerprint,observed.values());}catch(org.json.JSONException invalid){throw new IOException("Не удалось сохранить распределение",invalid);}
        return summary+"\n\n"+CountryRouteEvidence.report(new ArrayList<>(observed.values()));
    }
    String runCountry(String country,String fingerprint,boolean refresh,Consumer<String> progress,java.util.function.ToLongFunction<String> vpnProbe)throws IOException{
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(context);
        CountryRouteEvidence.clear(prefs);
        List<CountryByeDpi.Row> rows=new ArrayList<>();
        try{
            if(!available(context))throw new IOException("ByeDPI недоступен");
            Network n=ordinary();check(n);
            CountryByeDpi.save(prefs,country,fingerprint,rows,false);
            List<String> hosts=CountryByeDpi.targets(prefs,country,n,refresh,progress);
            Map<String,InetAddress> failed=new LinkedHashMap<>();
            Map<String,CountryRouteEvidence.Row> observed=new LinkedHashMap<>();
            for(String host:hosts)observed.put(host,new CountryRouteEvidence.Row(host));
            if(vpnProbe!=null)for(CountryRouteEvidence.Row row:observed.values()){
                check(n);progress.accept("VPN · HTTPS через прокси · "+row.host);
                row.vpn=vpnProbe.applyAsLong(row.host)>=0;check(n);
            }
            int resolved=0;
            for(String host:hosts){
                check(n);
                progress.accept("Контроль напрямую · "+host);
                InetAddress ip=null;
                try{for(InetAddress a:n.getAllByName(host))if(publicTarget(a)){ip=a;break;}}
                catch(UnknownHostException ignored){}
                if(ip!=null){resolved++;if(countryProbe(host,ip,0,n)>=0&&countryProbe(host,ip,0,n)>=0)observed.get(host).direct=true;else failed.put(host,ip);}
            }
            if(resolved==0)return finishCountryEvidence(prefs,country,fingerprint,n,observed,"Нет публичных адресов для прямой проверки; VPN-результаты предварительные.");
            if(failed.isEmpty())return finishCountryEvidence(prefs,country,fingerprint,n,observed,"Прямой HTTPS подтверждён для разрешённых адресов.");
            progress.accept("Контроль SOCKS без модификации");
            Map<String,Long> plain=countryHop(new Strategy("Контроль",Collections.emptyList()),failed,n);
            failed.keySet().removeAll(plain.keySet());
            // Confirm direct failure again, excluding transient failures.
            for(Iterator<Map.Entry<String,InetAddress>> it=failed.entrySet().iterator();it.hasNext();){
                Map.Entry<String,InetAddress> entry=it.next();
                if(countryProbe(entry.getKey(),entry.getValue(),0,n)>=0){if(countryProbe(entry.getKey(),entry.getValue(),0,n)>=0)observed.get(entry.getKey()).direct=true;it.remove();}
            }
            if(failed.isEmpty())return finishCountryEvidence(prefs,country,fingerprint,n,observed,"Нет адресов, недоступных в обеих контрольных проверках.");
            Map<String,InetAddress> selected=new LinkedHashMap<>();
            for(Map.Entry<String,InetAddress> entry:failed.entrySet()){
                selected.put(entry.getKey(),entry.getValue());if(selected.size()==CountryByeDpi.MAX_TARGETS)break;
            }
            List<ByeDpiPresets.Entry> entries=ByeDpiPresets.external(ByeDpiPresets.BUNDLED);
            CountryByeDpi.save(prefs,country,fingerprint,rows,false);
            for(ByeDpiPresets.Entry e:entries){
                check(n);
                progress.accept("Проверка "+(rows.size()+1)+"/"+entries.size()+" · "+e.name+" · "+String.join(", ",selected.keySet()));
                Map<String,Long> hits=Collections.emptyMap();
                if(e.strategy!=null)try{hits=countryHop(e.strategy,selected,n);}
                catch(IOException|RuntimeException failure){check(n);progress.accept(e.name+" · "+describe(failure));}
                long sum=0;for(long ms:hits.values())sum+=ms;
                for(Map.Entry<String,Long> hit:hits.entrySet())observed.get(hit.getKey()).hit(e.key(),hit.getValue());
                rows.add(new CountryByeDpi.Row(e.key(),hits.size(),selected.size(),hits.isEmpty()?-1:sum/hits.size()));
                check(n);
                if(!ScanNetwork.matches(fingerprint,ScanNetwork.current(context)))throw new IOException("Сеть изменилась");
                CountryByeDpi.save(prefs,country,fingerprint,rows,false);
                progress.accept(CountryByeDpi.report(rows));
            }
            check(n);
            // Recheck each provisional per-host winner before it can change a route.
            for(CountryRouteEvidence.Row row:observed.values())if(!row.strategy.isEmpty()){
                check(n);progress.accept("Повтор HTTPS · "+row.host);
                try{if(countryHop(ByeDpiPresets.selected(row.strategy),Collections.singletonMap(row.host,selected.get(row.host)),n).isEmpty())row.strategy="";}
                catch(IOException|RuntimeException failure){check(n);row.strategy="";}
            }
            check(n);CountryByeDpi.save(prefs,country,fingerprint,rows,true);
            return finishCountryEvidence(prefs,country,fingerprint,n,observed,CountryByeDpi.report(rows));
        }finally{stopProcess();watchdog.shutdownNow();}
    }
    private List<ByeDpiStrategySelector.Result> scan(List<Strategy> strategies,List<String> hosts,Consumer<String> progress)throws IOException{
        if(!available(context))throw new IOException("Нативный ByeDPI отсутствует");
        Network n=ordinary();check(n);
        Map<String,List<InetAddress>> resolved=new LinkedHashMap<>();
        for(String host:hosts){
            check(n);
            try{List<InetAddress> addresses=diagnosticAddresses(n.getAllByName(host));resolved.put(host,addresses);progress.accept("DNS · "+host+" · "+addresses);}
            catch(UnknownHostException failure){progress.accept("DNS · "+host+" · "+describe(failure));}
        }
        int direct=0;
        progress.accept("Контроль напрямую (обычная сеть, без SOCKS)");
        for(String host:hosts)if(diagnoseHost("Напрямую",host,resolved.get(host),0,n,null,progress)>=0)direct++;
        progress.accept("Контроль напрямую: "+direct+"/"+hosts.size());
        // Always run a no-modification SOCKS baseline even when the custom list omitted it.
        Strategy baseline=null;
        for(Strategy candidate:strategies)if(candidate.args.isEmpty()){baseline=candidate;break;}
        boolean listed=baseline!=null;
        if(!listed)baseline=new Strategy("Контроль SOCKS без модификации",Collections.emptyList());
        ByeDpiStrategySelector.Result plain=diagnoseStrategy(baseline,hosts,resolved,n,progress);
        progress.accept("Контроль SOCKS: "+plain.passed+"/"+plain.total);
        List<ByeDpiStrategySelector.Result> results=new ArrayList<>();
        if(listed)results.add(plain);
        for(Strategy strategy:strategies){
            if(strategy==baseline)continue;
            results.add(diagnoseStrategy(strategy,hosts,resolved,n,progress));
        }
        check(n);
        // An unsuccessful scan is not evidence that no strategy works if even
        // the controls could not establish a valid HTTPS path.
        if(ByeDpiStrategySelector.select(results)==null && plain.passed==0)
            throw new IOException(direct>0
                    ?"Напрямую HTTPS доступен, но контроль SOCKS не прошёл. Результат подбора недостоверен."
                    :"Ни прямой HTTPS, ни контроль SOCKS не прошли. Проверьте DNS, TCP, TLS и сеть; результат подбора недостоверен.");
        return ByeDpiStrategySelector.rank(results);
    }
}

