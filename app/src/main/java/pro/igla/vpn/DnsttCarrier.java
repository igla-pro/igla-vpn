package pro.igla.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.InetAddresses;
import android.net.LinkProperties;
import android.net.Network;
import android.util.Base64;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.Locale;
import java.util.concurrent.*;
import org.json.JSONObject;

/** Native upstream DNSTT + pinned SSH TCP forwarding.
 * The native processes only connect to loopback; Java owns all protected DNS transports.
 */
final class DnsttCarrier implements AutoCloseable {
    interface Guard {void check() throws IOException;}
    private static final InetAddress LOOP=InetAddress.getLoopbackAddress();
    private static final SecureRandom RANDOM=new SecureRandom();
    private final byte[] token=new byte[32];
    private DatagramSocket bridge;
    private final Object dnsSelectionLock=new Object();
    private final List<DnsPath> dnsPaths=new ArrayList<>();
    private final Set<DatagramSocket> pendingUdp=new HashSet<>();
    private volatile DnsPath selectedDns;
    private volatile String dnsTransport="—";
    private ThreadPoolExecutor dnsWorkers;
    private Network dnsNetwork;
    private TunnelService dnsService;
    private static final class DnsPath {
        final String label;
        final InetAddress udp;
        final DnsSettings.Endpoint endpoint;
        final SubscriptionDns client;
        DnsPath(InetAddress udp){this.label="UDP";this.udp=udp;endpoint=null;client=null;}
        DnsPath(String label,String address,TunnelService service,Network network){
            this.label=label;udp=null;endpoint=new DnsSettings.Endpoint(address);
            client=new SubscriptionDns(null,network,service,0,true);
        }
    }
    private Process dnstt,ssh;
    private volatile SocketAddress peer;
    private volatile boolean closed;
    private volatile String stage="запуск клиента", nativeProblem="", sshProblem="", bridgeProblem="";
    private final java.util.concurrent.atomic.AtomicLong queries=new java.util.concurrent.atomic.AtomicLong(),answers=new java.util.concurrent.atomic.AtomicLong();
    private int sshPort;
    /** Only locally generated fixed categories and counters are exposed to UI. */
    static final class Diagnostic extends IOException {
        Diagnostic(String detail){super("DNSTT: "+detail);}
    }
    private Diagnostic failure(String detail){
        return new Diagnostic(detail+" · этап: "+stage+" · DNS: "+dnsTransport+" · DNS TXT попыток="+queries.get()+", получено="+answers.get());
    }
    private static String sshIssue(String code){
        switch(code){
            case "CONFIG":return "некорректная конфигурация SSH";
            case "LOCAL_ENDPOINT":return "некорректный локальный адрес";
            case "LOCAL_CLIENT":return "локальный клиент DNSTT недоступен";
            case "HOST_KEY_ED25519":return "отпечаток ключа SSH ED25519 не совпадает";
            case "HOST_KEY_RSA":return "отпечаток ключа SSH RSA не совпадает";
            case "HOST_KEY_ECDSA":return "отпечаток ключа SSH ECDSA не совпадает";
            case "HOST_KEY_OTHER":return "отпечаток ключа SSH не совпадает";
            case "SSH_AUTH":return "SSH отклонил аутентификацию пользователя";
            case "SSH_TIMEOUT":return "таймаут SSH";
            case "SSH_AFTER_KEY":return "SSH закрыл или отклонил соединение после проверки ключа";
            case "SSH_ALGORITHM":return "не согласованы алгоритмы SSH";
            case "SSH_EOF":return "соединение закрыто до проверки SSH-ключа";
            case "SSH_HANDSHAKE":return "ошибка рукопожатия SSH";
            case "LOCAL_LISTENER":return "не удалось открыть локальный порт SSH";
            case "SSH_SESSION_CLOSED":return "SSH-сеанс завершён";
            default:return "ошибка SSH";
        }
    }
    private String processProblem(String fallback){
        if(!bridgeProblem.isEmpty())return bridgeProblem;
        if(!sshProblem.isEmpty())return sshProblem;
        if(!nativeProblem.isEmpty())return nativeProblem;
        return fallback;
    }

    static boolean available(Context c){
        File dir=new File(c.getApplicationInfo().nativeLibraryDir);
        return new File(dir,"libigla_dnstt.so").canExecute()&&new File(dir,"libigla_dnstt_ssh.so").canExecute();
    }
    DnsttCarrier(Context context,TunnelService service,Network network,RelaySettings cfg,Guard guard)throws IOException{
        DnsttEndpoint endpoint=DnsttEndpoint.parse(cfg.endpoint);
        if(!available(context))throw failure("нативный клиент отсутствует в сборке");
        try{
            guard.check();
            if(network==null)throw failure("физическая сеть недоступна");
            dnsNetwork=network;dnsService=service;
            prepareDns(context,endpoint);
            bridge=new DatagramSocket(new InetSocketAddress("127.0.0.1",0));
            dnsWorkers=new ThreadPoolExecutor(6,6,0L,TimeUnit.MILLISECONDS,new ArrayBlockingQueue<>(32),task->{
                Thread worker=new Thread(task,"dnstt-dns-exchange");worker.setDaemon(true);return worker;
            },new ThreadPoolExecutor.AbortPolicy());
            thread("dnstt-dns-up",()->forwardQueries(endpoint.zone));
            int port;
            try(ServerSocket reservation=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=reservation.getLocalPort();}
            File dir=new File(context.getApplicationInfo().nativeLibraryDir);
            dnstt=new ProcessBuilder(new File(dir,"libigla_dnstt.so").getPath(),"-udp","127.0.0.1:"+bridge.getLocalPort(),
                "-pubkey",cfg.keyHex,endpoint.zone,"127.0.0.1:"+port).redirectErrorStream(true).start();
            dnstt.getOutputStream().close();
            thread("dnstt-log",()->readNativeLog(dnstt.getInputStream()));
            ssh=new ProcessBuilder(new File(dir,"libigla_dnstt_ssh.so").getPath()).redirectErrorStream(true).start();
            RANDOM.nextBytes(token);
            JSONObject config=new JSONObject().put("Address","127.0.0.1:"+port).put("User",endpoint.user)
                .put("Password",endpoint.password).put("Fingerprint",endpoint.fingerprint).put("Token",Base64.encodeToString(token,Base64.NO_WRAP));
            try(OutputStream output=ssh.getOutputStream()){output.write(config.toString().getBytes(StandardCharsets.UTF_8));}
            CompletableFuture<Integer> ready=new CompletableFuture<>();
            thread("dnstt-ssh-ready",()->readSshLog(ready));
            long deadline=android.os.SystemClock.elapsedRealtime()+75000;
            while(true){
                guard.check();
                try{sshPort=ready.get(250,TimeUnit.MILLISECONDS);verify();break;}
                catch(TimeoutException wait){
                    if(closed||!dnstt.isAlive()||!ssh.isAlive()){
                        // Let the merged output reader consume the final error before destroying the child.
                        try{sshPort=ready.get(500,TimeUnit.MILLISECONDS);verify();break;}
                        catch(TimeoutException exit){throw failure(processProblem("нативный процесс завершился"));}
                    }
                    if(android.os.SystemClock.elapsedRealtime()>deadline)throw failure(processProblem("таймаут DNS/SSH"));
                }
            }
        }catch(Exception failure){
            if(failure instanceof Diagnostic)android.util.Log.w("IglaDnstt",failure.getMessage());
            close();
            if(failure instanceof ExecutionException&&failure.getCause() instanceof IOException)throw (IOException)failure.getCause();
            if(failure instanceof Diagnostic)throw (Diagnostic)failure;
            if(failure instanceof InterruptedException)Thread.currentThread().interrupt();
            if(failure instanceof IOException&&!(failure instanceof SocketException)){
                String reason=Checks.reason(failure);
                if(!reason.startsWith("неизвестная ошибка"))throw failure(processProblem(reason));
            }
            throw failure(processProblem("запуск DNS/SSH не удался ("+failure.getClass().getSimpleName()+")"));
        }
    }
    private static void thread(String name,Runnable task){Thread t=new Thread(task,name);t.setDaemon(true);t.start();}
    private void readNativeLog(InputStream in){
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(in,StandardCharsets.UTF_8))){
            String line;while((line=reader.readLine())!=null){
                String m=line.toLowerCase(Locale.ROOT);
                if(m.contains("public key")||m.contains("pubkey")){if(m.contains("invalid")||m.contains("error"))nativeProblem="клиент отклонил публичный ключ DNSTT";}
                else if(m.contains("permission denied")||m.contains("operation not permitted"))nativeProblem="системный отказ запуска DNSTT";
                else if(m.contains("address already in use"))nativeProblem="локальный порт DNSTT занят";
                else if(m.contains("connection refused"))nativeProblem="DNS/локальное соединение отклонено";
            }
        }catch(IOException ignored){}
    }
    private void readSshLog(CompletableFuture<Integer> ready){
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(ssh.getInputStream(),StandardCharsets.UTF_8))){
            String line;while((line=reader.readLine())!=null){
                if(line.equals("STAGE DNS_TCP"))stage="локальный TCP · ожидание SSH";
                else if(line.equals("STAGE SSH_AUTH"))stage="ключ SSH проверен · аутентификация";
                else if(line.startsWith("ERROR ")){
                    sshProblem=sshIssue(line.substring(6));ready.completeExceptionally(failure(sshProblem));
                    android.util.Log.w("IglaDnstt",failure(sshProblem).getMessage());
                }else if(line.startsWith("READY ")){
                    try{int value=Integer.parseInt(line.substring(6));if(value>0&&value<=65535){
                        stage="SSH готов · открытие TCP-канала";ready.complete(value);
                    }}catch(NumberFormatException ignored){}
                }else if(line.contains("host key mismatch")){
                    sshProblem="отпечаток SSH не совпадает";ready.completeExceptionally(failure(sshProblem));
                }else if(line.contains("authentication")){
                    sshProblem="ошибка SSH-аутентификации или рукопожатия";ready.completeExceptionally(failure(sshProblem));
                }
            }
        }catch(IOException ignored){}finally{
            ready.completeExceptionally(failure(processProblem("SSH-туннель не запустился")));
        }
    }
    private static boolean queryForZone(byte[] data,int size,String zone){
        if(size<17||(data[2]&0x80)!=0||data[4]!=0||data[5]!=1)return false;
        int pos=12;StringBuilder name=new StringBuilder();
        while(pos<size){
            int len=data[pos++]&255;
            if(len==0)break;
            if(len>63||pos+len>size)return false;
            if(name.length()>0)name.append('.');
            name.append(new String(data,pos,len,StandardCharsets.US_ASCII));pos+=len;
        }
        if(pos+4>size||data[pos]!=0||(data[pos+1]&255)!=16)return false;
        String q=name.toString().toLowerCase(Locale.ROOT);
        return q.endsWith("."+zone);
    }
    private void prepareDns(Context context,DnsttEndpoint cfg)throws IOException{
        DnsttEndpoint.Transport mode=cfg.transport;
        InetAddress custom=cfg.resolver.isEmpty()?null:InetAddresses.parseNumericAddress(cfg.resolver);
        if(mode==DnsttEndpoint.Transport.AUTO||mode==DnsttEndpoint.Transport.UDP){
            InetAddress udp=custom;
            if(udp==null){
                ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
                LinkProperties lp=cm==null?null:cm.getLinkProperties(dnsNetwork);
                List<InetAddress> servers=lp==null?java.util.Collections.emptyList():lp.getDnsServers();
                if(!servers.isEmpty())udp=servers.get(0);
            }
            if(udp!=null)dnsPaths.add(new DnsPath(udp));
        }
        String ip=custom==null?"1.1.1.1":custom.getHostAddress();
        String host=ip.contains(":")?"["+ip+"]":ip;
        if(mode==DnsttEndpoint.Transport.AUTO||mode==DnsttEndpoint.Transport.DOH)
            dnsPaths.add(new DnsPath("DoH","https://"+host+"/dns-query",dnsService,dnsNetwork));
        if(mode==DnsttEndpoint.Transport.AUTO||mode==DnsttEndpoint.Transport.DOT)
            dnsPaths.add(new DnsPath("DoT","tls://"+host,dnsService,dnsNetwork));
        if(dnsPaths.isEmpty())throw failure("DNS сети недоступен");
        dnsTransport=mode==DnsttEndpoint.Transport.AUTO?"Авто":dnsPaths.get(0).label;
        if(mode!=DnsttEndpoint.Transport.AUTO)selectedDns=dnsPaths.get(0);
    }
    private byte[] exchange(DnsPath path,byte[] request)throws IOException{
        if(closed)throw new IOException("DNSTT DNS stopped");
        queries.incrementAndGet();
        if(path.client!=null)return path.client.exchangeWire(path.endpoint,request);
        try(DatagramSocket socket=new DatagramSocket(null)){
            synchronized(this){
                if(closed)throw new IOException("DNSTT DNS stopped");
                pendingUdp.add(socket);
            }
            try{
                if(dnsService!=null)LocalPhysicalSockets.prepare(dnsService,dnsNetwork,socket);
                else dnsNetwork.bindSocket(socket);
                socket.connect(new InetSocketAddress(path.udp,53));socket.setSoTimeout(3000);
                socket.send(new DatagramPacket(request,request.length));
                DatagramPacket answer=new DatagramPacket(new byte[65535],65535);
                socket.receive(answer);
                byte[] reply=java.util.Arrays.copyOf(answer.getData(),answer.getLength());
                if(reply.length<12||reply[0]!=request[0]||reply[1]!=request[1]||(reply[2]&128)==0)
                    throw new IOException("DNS response mismatch");
                return reply;
            }finally{synchronized(this){pendingUdp.remove(socket);}}
        }
    }
    private static int dnsNameEnd(byte[] data,int start){
        int offset=start;
        while(offset<data.length){
            int length=data[offset++]&255;
            if(length==0)return offset;
            if((length&192)==192)return offset<data.length?offset+1:-1;
            if(length>63||offset+length>data.length)return -1;
            offset+=length;
        }
        return -1;
    }
    private static boolean usableDnsAnswer(byte[] reply){
        if(reply.length<12||(reply[2]&2)!=0||(reply[3]&15)!=0||reply[4]!=0||reply[5]!=1)return false;
        int pos=dnsNameEnd(reply,12);
        if(pos<0||pos+4>reply.length)return false;
        pos+=4;
        int count=(reply[6]&255)*256+(reply[7]&255);
        for(int i=0;i<count;i++){
            pos=dnsNameEnd(reply,pos);
            if(pos<0||pos+10>reply.length)return false;
            int type=(reply[pos]&255)*256+(reply[pos+1]&255),clazz=(reply[pos+2]&255)*256+(reply[pos+3]&255);
            int length=(reply[pos+8]&255)*256+(reply[pos+9]&255);
            pos+=10;
            if(pos+length>reply.length)return false;
            if(type==16&&clazz==1&&length>0)return true;
            pos+=length;
        }
        return false;
    }
    /** Auto probes the real DNSTT TXT query, once per session. A successful
     * transport is pinned for the rest of the session; explicit modes never fall back. */
    private byte[] exchangeDns(byte[] request)throws IOException{
        DnsPath path=selectedDns;
        if(path==null){
            synchronized(dnsSelectionLock){
                path=selectedDns;
                if(path==null){
                    for(DnsPath candidate:dnsPaths){
                        if(closed)throw new IOException("DNSTT DNS stopped");
                        dnsTransport="Авто → "+candidate.label;
                        try{
                            byte[] reply=exchange(candidate,request);
                            if(!usableDnsAnswer(reply))throw new IOException("DNS TXT answer unavailable");
                            dnsTransport=candidate.label;selectedDns=candidate;
                            return reply;
                        }catch(IOException|RuntimeException unavailable){
                            bridgeProblem="нет пригодного DNS TXT через "+candidate.label;
                        }
                    }
                    throw new IOException("DNS transports unavailable");
                }
            }
        }
        return exchange(path,request);
    }
    private void forwardQueries(String zone){
        try{while(!closed){
            byte[] buf=new byte[65535];
            DatagramPacket packet=new DatagramPacket(buf,buf.length);bridge.receive(packet);
            if(!packet.getAddress().isLoopbackAddress()||!queryForZone(buf,packet.getLength(),zone))continue;
            if(peer==null)peer=packet.getSocketAddress();
            if(!peer.equals(packet.getSocketAddress()))continue;
            byte[] request=java.util.Arrays.copyOf(buf,packet.getLength());
            SocketAddress target=packet.getSocketAddress();
            try{dnsWorkers.execute(()->{
                try{
                    byte[] reply=exchangeDns(request);
                    if(!closed){
                        bridge.send(new DatagramPacket(reply,reply.length,target));answers.incrementAndGet();
                        bridgeProblem=usableDnsAnswer(reply)?"":"DNS не вернул пригодный TXT";
                    }
                }catch(IOException|RuntimeException unavailable){
                    if(!closed)bridgeProblem="сбой DNS TXT · "+dnsTransport;
                }
            });}catch(RejectedExecutionException ignored){
                // Bounded queue: DNSTT retries dropped DNS queries; never create unbounded workers.
            }
        }}catch(IOException stopped){if(!closed){bridgeProblem="локальный DNS-мост остановлен";close();}}
    }
    void verify()throws IOException{
        if(closed||sshPort==0||ssh==null||!ssh.isAlive()||dnstt==null||!dnstt.isAlive())throw failure(processProblem("SSH-туннель остановлен"));
    }
    Socket connect(String target)throws IOException{
        verify();byte[] dst=target.getBytes(StandardCharsets.US_ASCII);
        if(dst.length==0||dst.length>512)throw new IOException("DNSTT: неверная цель");
        Socket s=new Socket();
        try{
            s.connect(new InetSocketAddress("127.0.0.1",sshPort),3000);s.setSoTimeout(60000);
            DataOutputStream output=new DataOutputStream(s.getOutputStream());
            output.write(token);output.writeShort(dst.length);output.write(dst);output.flush();
            int status=s.getInputStream().read();
            if(status!=0)throw failure(processProblem(status<0?"локальный SSH-процесс закрыл соединение":"SSH-сервер отклонил TCP-канал"));
            s.setSoTimeout(0);return s;
        }catch(IOException e){try{s.close();}catch(IOException ignored){}
            if(e instanceof Diagnostic){android.util.Log.w("IglaDnstt",e.getMessage());throw e;}
            Diagnostic issue=failure(processProblem(e instanceof SocketTimeoutException?"таймаут открытия TCP-канала":"ошибка открытия TCP-канала"));android.util.Log.w("IglaDnstt",issue.getMessage());throw issue;}
    }
    @Override public synchronized void close(){
        closed=true;
        if(bridge!=null)bridge.close();
        if(dnsWorkers!=null)dnsWorkers.shutdownNow();
        for(DatagramSocket socket:pendingUdp)socket.close();
        pendingUdp.clear();
        for(DnsPath path:dnsPaths)if(path.client!=null)path.client.close();
        if(ssh!=null)ssh.destroyForcibly();if(dnstt!=null)dnstt.destroyForcibly();
    }
}
