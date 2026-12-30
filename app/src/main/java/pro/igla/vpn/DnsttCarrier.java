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
import java.util.List;
import java.util.Locale;
import java.util.concurrent.*;
import org.json.JSONObject;

/** Native upstream DNSTT (UDP DNS) + pinned SSH TCP forwarding.
 * The native processes only connect to loopback; Java owns the protected DNS socket.
 */
final class DnsttCarrier implements AutoCloseable {
    interface Guard {void check() throws IOException;}
    private static final InetAddress LOOP=InetAddress.getLoopbackAddress();
    private static final SecureRandom RANDOM=new SecureRandom();
    private final byte[] token=new byte[32];
    private DatagramSocket bridge,remote;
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
        return new Diagnostic(detail+" · этап: "+stage+" · DNS TXT отправлено="+queries.get()+", получено="+answers.get());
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
            InetAddress resolver;
            if(endpoint.resolver.isEmpty()){
                LinkProperties lp=context.getSystemService(ConnectivityManager.class).getLinkProperties(network);
                List<InetAddress> servers=lp==null?java.util.Collections.emptyList():lp.getDnsServers();
                if(servers.isEmpty())throw failure("DNS сети недоступен");
                resolver=servers.get(0);
            }else resolver=InetAddresses.parseNumericAddress(endpoint.resolver);
            bridge=new DatagramSocket(new InetSocketAddress("127.0.0.1",0));
            remote=new DatagramSocket(null);
            if(service!=null&&!service.protect(remote))throw failure("защита сокета VPN отклонена");
            network.bindSocket(remote);
            remote.connect(new InetSocketAddress(resolver,53));
            thread("dnstt-dns-up",()->forwardQueries(endpoint.zone));
            thread("dnstt-dns-down",this::forwardAnswers);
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
    private void forwardQueries(String zone){
        try{while(!closed){
            byte[] buf=new byte[65535];
            DatagramPacket packet=new DatagramPacket(buf,buf.length);bridge.receive(packet);
            if(!packet.getAddress().isLoopbackAddress()||!queryForZone(buf,packet.getLength(),zone))continue;
            if(peer==null)peer=packet.getSocketAddress();
            if(!peer.equals(packet.getSocketAddress()))continue;
            remote.send(new DatagramPacket(buf,packet.getLength()));queries.incrementAndGet();
        }}catch(IOException stopped){if(!closed){bridgeProblem="сбой отправки DNS TXT";close();}}
    }
    private void forwardAnswers(){
        try{while(!closed){
            byte[] buf=new byte[65535];DatagramPacket packet=new DatagramPacket(buf,buf.length);remote.receive(packet);
            SocketAddress current=peer;if(current!=null){bridge.send(new DatagramPacket(buf,packet.getLength(),current));answers.incrementAndGet();}
        }}catch(IOException stopped){if(!closed){bridgeProblem="сбой получения DNS-ответа";close();}}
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
        if(bridge!=null)bridge.close();if(remote!=null)remote.close();
        if(ssh!=null)ssh.destroyForcibly();if(dnstt!=null)dnstt.destroyForcibly();
    }
}
