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
    private int sshPort;

    static boolean available(Context c){
        File dir=new File(c.getApplicationInfo().nativeLibraryDir);
        return new File(dir,"libigla_dnstt.so").canExecute()&&new File(dir,"libigla_dnstt_ssh.so").canExecute();
    }
    DnsttCarrier(Context context,TunnelService service,Network network,RelaySettings cfg,Guard guard)throws IOException{
        DnsttEndpoint endpoint=DnsttEndpoint.parse(cfg.endpoint);
        if(!available(context))throw new IOException("DNSTT: нативный клиент отсутствует в сборке");
        try{
            guard.check();
            InetAddress resolver;
            if(endpoint.resolver.isEmpty()){
                LinkProperties lp=context.getSystemService(ConnectivityManager.class).getLinkProperties(network);
                List<InetAddress> servers=lp==null?java.util.Collections.emptyList():lp.getDnsServers();
                if(servers.isEmpty())throw new IOException("DNSTT: DNS сети недоступен");
                resolver=servers.get(0);
            }else resolver=InetAddresses.parseNumericAddress(endpoint.resolver);
            bridge=new DatagramSocket(new InetSocketAddress("127.0.0.1",0));
            remote=new DatagramSocket(null);
            if(service!=null&&!service.protect(remote))throw new IOException("DNSTT: protect failed");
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
            thread("dnstt-log",()->drain(dnstt.getInputStream()));
            ssh=new ProcessBuilder(new File(dir,"libigla_dnstt_ssh.so").getPath()).redirectErrorStream(true).start();
            RANDOM.nextBytes(token);
            JSONObject config=new JSONObject().put("Address","127.0.0.1:"+port).put("User",endpoint.user)
                .put("Password",endpoint.password).put("Fingerprint",endpoint.fingerprint).put("Token",Base64.encodeToString(token,Base64.NO_WRAP));
            try(OutputStream output=ssh.getOutputStream()){output.write(config.toString().getBytes(StandardCharsets.UTF_8));}
            FutureTask<Integer> ready=new FutureTask<>(()->{
                try(BufferedReader reader=new BufferedReader(new InputStreamReader(ssh.getInputStream(),StandardCharsets.UTF_8))){
                    String line;
                    while((line=reader.readLine())!=null){
                        if(line.startsWith("READY ")){
                            int value=Integer.parseInt(line.substring(6));
                            if(value>0&&value<=65535)return value;
                        }
                        if(line.contains("host key mismatch"))throw new IOException("DNSTT: отпечаток SSH не совпадает");
                        if(line.contains("authentication"))throw new IOException("DNSTT: ошибка SSH-аутентификации или проверки ключа");
                    }
                    throw new IOException("DNSTT: SSH-туннель не запустился");
                }
            });
            thread("dnstt-ssh-ready",ready);
            long deadline=android.os.SystemClock.elapsedRealtime()+75000;
            while(true){
                guard.check();
                if(!dnstt.isAlive())throw new IOException("DNSTT: нативный клиент завершился");
                try{sshPort=ready.get(250,TimeUnit.MILLISECONDS);break;}
                catch(TimeoutException wait){if(android.os.SystemClock.elapsedRealtime()>deadline)throw new IOException("DNSTT: таймаут DNS/SSH");}
            }
        }catch(Exception failure){
            close();
            if(failure instanceof ExecutionException&&failure.getCause() instanceof IOException)throw (IOException)failure.getCause();
            if(failure instanceof IOException)throw (IOException)failure;
            if(failure instanceof InterruptedException)Thread.currentThread().interrupt();
            throw new IOException("DNSTT: запуск DNS/SSH не удался",failure);
        }
    }
    private static void thread(String name,Runnable task){Thread t=new Thread(task,name);t.setDaemon(true);t.start();}
    private static void drain(InputStream in){try(InputStream src=in){byte[] b=new byte[4096];while(src.read(b)>=0){}}catch(IOException ignored){}}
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
            remote.send(new DatagramPacket(buf,packet.getLength()));
        }}catch(IOException stopped){close();}
    }
    private void forwardAnswers(){
        try{while(!closed){
            byte[] buf=new byte[65535];DatagramPacket packet=new DatagramPacket(buf,buf.length);remote.receive(packet);
            SocketAddress current=peer;if(current!=null)bridge.send(new DatagramPacket(buf,packet.getLength(),current));
        }}catch(IOException stopped){close();}
    }
    void verify()throws IOException{
        if(closed||sshPort==0||ssh==null||!ssh.isAlive()||dnstt==null||!dnstt.isAlive())throw new IOException("DNSTT: SSH-туннель остановлен");
    }
    Socket connect(String target)throws IOException{
        verify();byte[] dst=target.getBytes(StandardCharsets.US_ASCII);
        if(dst.length==0||dst.length>512)throw new IOException("DNSTT: неверная цель");
        Socket s=new Socket();
        try{
            s.connect(new InetSocketAddress("127.0.0.1",sshPort),3000);s.setSoTimeout(60000);
            DataOutputStream output=new DataOutputStream(s.getOutputStream());
            output.write(token);output.writeShort(dst.length);output.write(dst);output.flush();
            if(s.getInputStream().read()!=0)throw new IOException("DNSTT: SSH не открыл TCP-канал");
            s.setSoTimeout(0);return s;
        }catch(IOException e){try{s.close();}catch(IOException ignored){}throw e;}
    }
    @Override public synchronized void close(){
        closed=true;
        if(bridge!=null)bridge.close();if(remote!=null)remote.close();
        if(ssh!=null)ssh.destroyForcibly();if(dnstt!=null)dnstt.destroyForcibly();
    }
}
