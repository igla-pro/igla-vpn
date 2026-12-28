package pro.igla.vpn;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.Semaphore;

/** Authenticated loopback selector for HEV. Native ByeDPI/relay routes remain
 * loopback-only; explicit direct routes use protected physical-network sockets. */
final class LocalSocksSplit implements AutoCloseable {
    final String user=UUID.randomUUID().toString().replace("-","");
    final String pass=UUID.randomUUID().toString().replace("-","");
    private final int tcp,udp;
    private final TunnelService service;
    private final android.net.Network network;
    private final Set<InetAddress> resolvers;
    private final String upstreamUser,upstreamPass;
    private final DnsSettings.Endpoint dnsEndpoint;
    private final boolean dnsViaByeDpi;
    private final SubscriptionDns resolver;
    private final java.util.concurrent.ThreadPoolExecutor dnsWorkers;
    private volatile java.util.function.Consumer<String> diagnostic;
    private final Map<String,Long> lastDiagnostic=new HashMap<>();
    private final ConnectionSettings.IpMode ipMode;
    private final DnsSettings.Strategy dnsStrategy;
    private final Set<DatagramSocket> datagrams=new HashSet<>();
    static final int DIRECT=0, BLOCK=-1;
    private final ServerSocket listener;
    private final Set<Socket> sockets=new HashSet<>();
    private final Semaphore slots=new Semaphore(48);
    private volatile boolean closed;
    LocalSocksSplit(int tcp,int udp)throws IOException{
        this(tcp,udp,null,null,Collections.emptySet(),ConnectionSettings.IpMode.DUAL);
    }
    LocalSocksSplit(int tcp,int udp,TunnelService service,android.net.Network network,Collection<InetAddress> resolvers,ConnectionSettings.IpMode ipMode)throws IOException{
        this(tcp,udp,service,network,resolvers,ipMode,null,null,null);
    }
    LocalSocksSplit(int tcp,int udp,TunnelService service,android.net.Network network,Collection<InetAddress> resolvers,ConnectionSettings.IpMode ipMode,String upstreamUser,String upstreamPass,DnsSettings.Endpoint dnsEndpoint)throws IOException{
        this(tcp,udp,service,network,resolvers,ipMode,upstreamUser,upstreamPass,dnsEndpoint,false);
    }
    LocalSocksSplit(int tcp,int udp,TunnelService service,android.net.Network network,Collection<InetAddress> resolvers,ConnectionSettings.IpMode ipMode,String upstreamUser,String upstreamPass,DnsSettings.Endpoint dnsEndpoint,boolean dnsViaByeDpi)throws IOException{
        this(tcp,udp,service,network,resolvers,ipMode,upstreamUser,upstreamPass,dnsEndpoint,dnsViaByeDpi,DnsSettings.Strategy.AUTO);
    }
    LocalSocksSplit(int tcp,int udp,TunnelService service,android.net.Network network,Collection<InetAddress> resolvers,ConnectionSettings.IpMode ipMode,String upstreamUser,String upstreamPass,DnsSettings.Endpoint dnsEndpoint,boolean dnsViaByeDpi,DnsSettings.Strategy dnsStrategy)throws IOException{
        this.dnsStrategy=ipMode==ConnectionSettings.IpMode.IPV4?DnsSettings.Strategy.IPV4:ipMode==ConnectionSettings.IpMode.IPV6?DnsSettings.Strategy.IPV6:Objects.requireNonNull(dnsStrategy);
        if(tcp<0||tcp>65535||udp<BLOCK||udp>65535||(service==null&&(tcp<1||udp<1))||(service!=null&&network==null))throw new IOException("SOCKS: invalid local routes");
        this.tcp=tcp;this.udp=udp;this.service=service;this.network=network;this.resolvers=new HashSet<>(resolvers);this.ipMode=ipMode;this.upstreamUser=upstreamUser;this.upstreamPass=upstreamPass;this.dnsEndpoint=dnsEndpoint;this.dnsViaByeDpi=dnsViaByeDpi;
        listener=new ServerSocket();
        try{listener.bind(new InetSocketAddress("127.0.0.1",0),16);}
        catch(IOException e){listener.close();throw e;}
        resolver=service==null?null:new SubscriptionDns(null,network,service,dnsEndpoint!=null&&dnsViaByeDpi?tcp:0,true);
        dnsWorkers=dnsEndpoint==null||resolver==null?null:new java.util.concurrent.ThreadPoolExecutor(4,4,0,java.util.concurrent.TimeUnit.MILLISECONDS,
            new java.util.concurrent.ArrayBlockingQueue<>(32),r->{Thread worker=new Thread(r,"igla-local-dns");worker.setDaemon(true);return worker;});
        Thread accept=new Thread(this::accept,"igla-socks-split");accept.setDaemon(true);accept.start();
    }
    void diagnostics(java.util.function.Consumer<String> sink){diagnostic=sink;}
    private void report(String phase,String route,InetSocketAddress destination,Throwable error){
        java.util.function.Consumer<String> sink=diagnostic;
        if(closed||sink==null)return;
        String kind=error instanceof javax.net.ssl.SSLException?"TLS":error instanceof SocketTimeoutException?"тайм-аут":
            error instanceof UnknownHostException?"DNS":error instanceof java.net.ConnectException?"CONNECT":error instanceof java.net.SocketException?"сокет":error.getClass().getSimpleName();
        String message=error.getMessage();
        if(message!=null&&message.toLowerCase(Locale.ROOT).contains("reset"))kind+=" · Connection reset";
        else if(message!=null&&(message.matches("DoH HTTP [0-9]{3}")||message.matches("SOCKS REP=[0-9]+")||message.matches("(TCP|UDP): (protect failed|bind failed|socket initialization failed)")||message.equals("physical network changed")||message.equals("DNS response mismatch")))kind+=" · "+message;
        String reason=connectionReason(error);
        if(!reason.isEmpty()&&!kind.contains(reason))kind+=" · "+reason;
        String target=destination==null?"":(" · "+(destination.getAddress()==null?"домен":destination.getAddress().getHostAddress())+":"+destination.getPort());
        emit(phase+" / "+route+" / "+kind,"noVPN · "+phase+" · "+route+target+" · "+kind,10000);
    }
    private static String connectionReason(Throwable error){
        for(Throwable cause=error;cause!=null;cause=cause.getCause()){
            if(cause instanceof android.system.ErrnoException){
                int errno=((android.system.ErrnoException)cause).errno;
                return android.system.OsConstants.errnoName(errno)==null?"errno="+errno:android.system.OsConstants.errnoName(errno);
            }
            String message=cause.getMessage();
            if(message==null)continue;
            String lower=message.toLowerCase(Locale.ROOT);
            for(String code:new String[]{"ENETUNREACH","EHOSTUNREACH","ECONNREFUSED","ECONNRESET","ETIMEDOUT","EPIPE","EACCES","EPERM","EADDRNOTAVAIL","ENETDOWN","ENOTCONN"})
                if(message.contains(code))return code;
            if(lower.contains("network is unreachable"))return "network unreachable";
            if(lower.contains("no route to host"))return "no route to host";
            if(lower.contains("connection refused"))return "connection refused";
            if(lower.contains("broken pipe"))return "broken pipe";
            if(lower.contains("port unreachable"))return "port unreachable";
        }
        return "";
    }
    private void emit(String key,String message,long interval){
        java.util.function.Consumer<String> sink=diagnostic;
        if(closed||sink==null)return;
        long now=android.os.SystemClock.elapsedRealtime();
        synchronized(lastDiagnostic){
            Long previous=lastDiagnostic.get(key);
            if(previous!=null&&now-previous<interval)return;
            if(lastDiagnostic.size()>=64)lastDiagnostic.clear();
            lastDiagnostic.put(key,now);
        }
        sink.accept(message);
    }
    // Only the two explicitly diagnosed Google hostnames are recorded.
    private void dnsEvidence(byte[] answer,String upstream){
        if(diagnostic==null||closed)return;
        String evidence=LocalDnsEvidence.describe(answer);
        if(evidence!=null)emit("DNS answer / "+upstream+" / "+evidence,"noVPN · DNS ответ · "+upstream+" · "+evidence,30000);
    }
    private void quicEvidence(String direction,InetSocketAddress address){
        if(address==null||address.getAddress()==null||address.getPort()!=443)return;
        emit("UDP 443 / "+direction+" / "+udpRoute(),"noVPN · UDP 443 / QUIC · "+udpRoute()+" · "+direction+" · "+address.getAddress().getHostAddress()+":443",30000);
    }
    private String dnsRoute(){return dnsEndpoint==null?"DNS сети":dnsEndpoint.type.toUpperCase(Locale.ROOT)+" / "+(dnsViaByeDpi&&!"udp".equals(dnsEndpoint.type)?"ByeDPI":"Direct");}
    private String tcpRoute(){return tcp==DIRECT?"Direct":upstreamUser==null?"ByeDPI":"Relay";}
    private String udpRoute(){return udp==DIRECT?"Direct":udp==BLOCK?"Block":upstreamUser==null?"ByeDPI":"Relay";}
    int port(){return listener.getLocalPort();}
    boolean isRunning(){return !closed&&!listener.isClosed();}
    private synchronized boolean register(Socket s){
        if(closed){quiet(s);return false;}
        sockets.add(s);return true;
    }
    private synchronized void release(Socket s){if(s!=null){sockets.remove(s);quiet(s);}}
    private static void quiet(Socket s){try{s.close();}catch(IOException ignored){}}
    private void accept(){
        try{
            while(!closed){
                Socket client=listener.accept();
                if(!slots.tryAcquire()){quiet(client);continue;}
                if(!register(client)){slots.release();continue;}
                Thread worker=new Thread(()->{try{serve(client);}finally{slots.release();}},"igla-socks-session");
                worker.setDaemon(true);worker.start();
            }
        }catch(IOException failure){close();}
    }
    private static byte[] read(InputStream in,int size)throws IOException{
        byte[] b=new byte[size];new DataInputStream(in).readFully(b);return b;
    }
    private static int one(InputStream in)throws IOException{
        int n=in.read();if(n<0)throw new EOFException();return n;
    }
    private static boolean equalsAscii(String expected,byte[] actual){
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),actual);
    }
    private void authenticate(InputStream in,OutputStream out)throws IOException{
        if(one(in)!=5)throw new IOException("SOCKS version");
        byte[] methods=read(in,one(in));boolean auth=false;
        for(byte m:methods)if(m==2)auth=true;
        out.write(new byte[]{5,(byte)(auth?2:255)});out.flush();
        if(!auth)throw new IOException("SOCKS auth required");
        if(one(in)!=1)throw new IOException("SOCKS auth version");
        byte[] u=read(in,one(in)),p=read(in,one(in));
        boolean ok=equalsAscii(user,u)&equalsAscii(pass,p);
        out.write(new byte[]{1,(byte)(ok?0:1)});out.flush();
        if(!ok)throw new IOException("SOCKS bad credentials");
    }
    /** Read a complete SOCKS request/response, including variable-length address. */
    private static byte[] frame(InputStream in)throws IOException{
        byte[] head=read(in,4);
        if(head[0]!=5||head[2]!=0)throw new IOException("SOCKS header");
        ByteArrayOutputStream out=new ByteArrayOutputStream(262);out.write(head);
        int n;
        switch(head[3]&255){
            case 1:n=4;break;
            case 4:n=16;break;
            case 3:n=one(in);if(n==0)throw new IOException("SOCKS domain");out.write(n);break;
            default:throw new IOException("SOCKS address");
        }
        out.write(read(in,n+2));return out.toByteArray();
    }
    private static void reply(OutputStream out,int code)throws IOException{
        out.write(new byte[]{5,(byte)code,0,1,0,0,0,0,0,0});out.flush();
    }
    private void serve(Socket client){
        Socket upstream=null;Thread reverse=null;
        String phase="SOCKS5 handshake",route=tcpRoute();InetSocketAddress target=null;
        boolean replied=false;
        try{
            client.setSoTimeout(10000);InputStream in=client.getInputStream();OutputStream out=client.getOutputStream();
            authenticate(in,out);
            byte[] request=frame(in);int cmd=request[1]&255;
            if(cmd!=1&&cmd!=3){reply(out,7);return;}
            InetSocketAddress destination=address(request,3);
            target=destination;
            boolean dns=cmd==1&&isDns(destination);
            route=dns?dnsRoute():cmd==3?udpRoute():tcpRoute();
            if(service!=null&&cmd==3){phase="UDP ASSOCIATE";splitUdp(client,out);return;}
            if(service!=null&&dns&&(dnsEndpoint!=null||dnsStrategy!=DnsSettings.Strategy.AUTO)){phase="DNS TCP";dnsTcp(client,in,out,destination);return;}
            if(service!=null&&cmd==1&&!dns&&!familyAllowed(destination.getAddress())){
                emit("TCP family / "+route,"noVPN · TCP · "+route+" · семейство IP запрещено: "+ipMode,10000);
                reply(out,2);return;
            }
            // HEV supplies IP destinations. Do not resolve unexpected domain requests
            // using the system resolver when a custom DNS is selected.
            if(dnsEndpoint!=null&&destination.isUnresolved()){reply(out,4);return;}
            if(service!=null&&cmd==1&&(tcp==DIRECT||dns)){
                phase="TCP protect/bind";upstream=new Socket(Proxy.NO_PROXY);if(!register(upstream))return;
                LocalPhysicalSockets.prepare(service,network,upstream);
                phase="TCP CONNECT";target=resolved(destination,dns);upstream.connect(target,6000);
                reply(out,0);replied=true;
                client.setSoTimeout(300000);upstream.setSoTimeout(300000);
                final Socket remote=upstream;
                final String selectedRoute=route;final InetSocketAddress selectedTarget=target;
                reverse=new Thread(()->pump(remote,client,"TCP download",selectedRoute,selectedTarget),"igla-socks-reverse");reverse.setDaemon(true);reverse.start();
                pump(client,remote,"TCP upload",selectedRoute,selectedTarget);reverse.join();return;
            }
            phase="SOCKS5 upstream CONNECT";
            if(service!=null&&cmd==1&&destination.isUnresolved()){
                destination=resolved(destination,false);target=destination;
                request=numericFrame(request,request.length,destination);
            }
            upstream=new Socket(Proxy.NO_PROXY);if(!register(upstream))return;
            upstream.connect(new InetSocketAddress("127.0.0.1",cmd==1?tcp:udp),3000);
            upstream.setSoTimeout(10000);
            InputStream from=upstream.getInputStream();OutputStream to=upstream.getOutputStream();
            int method=upstreamUser==null?0:2;
            to.write(new byte[]{5,1,(byte)method});to.flush();
            if(one(from)!=5||one(from)!=method){reply(out,1);return;}
            if(method==2){
                byte[] u=upstreamUser.getBytes(StandardCharsets.US_ASCII),p=upstreamPass.getBytes(StandardCharsets.US_ASCII);
                if(u.length<1||u.length>255||p.length<1||p.length>255)throw new IOException("SOCKS upstream credentials");
                to.write(1);to.write(u.length);to.write(u);to.write(p.length);to.write(p);to.flush();
                if(one(from)!=1||one(from)!=0){reply(out,1);return;}
            }
            to.write(request);to.flush();byte[] response=frame(from);
            // The UDP data plane must stay local. Do not honor any external
            // relay address even if the upstream would report success.
            if(cmd==3&&response[1]==0&&(response[3]!=1||response.length!=10||response[4]!=127||
                    ((response[8]&255)==0&&(response[9]&255)==0))){reply(out,1);return;}
            out.write(response);out.flush();replied=true;if(response[1]!=0){report(phase,route,target,new IOException("SOCKS REP="+(response[1]&255)));return;}
            client.setSoTimeout(300000);upstream.setSoTimeout(300000);
            final Socket remote=upstream;
            final String selectedRoute=route;final InetSocketAddress selectedTarget=destination;
            reverse=new Thread(()->pump(remote,client,"TCP download",selectedRoute,selectedTarget),"igla-socks-reverse");reverse.setDaemon(true);reverse.start();
            pump(client,remote,"TCP upload",selectedRoute,selectedTarget);
            // Preserve TCP half-close; an error or stop closes both sockets.
            reverse.join();
        }catch(IOException failure){
            // HEV can cancel a speculative connection before sending a full handshake.
            if(!(failure instanceof EOFException&&phase.equals("SOCKS5 handshake")))report(phase,route,target,failure);
            if(!replied&&(phase.equals("TCP CONNECT")||phase.equals("TCP protect/bind")||phase.equals("SOCKS5 upstream CONNECT")))try{reply(client.getOutputStream(),phase.equals("TCP CONNECT")?5:1);}catch(IOException ignored){}
            /* No alternate outbound. */}
        catch(InterruptedException stop){Thread.currentThread().interrupt();}
        finally{release(upstream);release(client);}
    }
    private static InetSocketAddress address(byte[] frame,int offset)throws IOException{
        try{
            int type=frame[offset++]&255;
            int n=type==1?4:type==4?16:type==3?frame[offset++]&255:-1;
            if(n<=0||offset+n+2>frame.length)throw new IOException("SOCKS address");
            int port=((frame[offset+n]&255)<<8)|(frame[offset+n+1]&255);
            if(type==3)return InetSocketAddress.createUnresolved(new String(frame,offset,n,StandardCharsets.US_ASCII),port);
            return new InetSocketAddress(InetAddress.getByAddress(Arrays.copyOfRange(frame,offset,offset+n)),port);
        }catch(IndexOutOfBoundsException e){throw new IOException("SOCKS address",e);}
    }
    private void dnsTcp(Socket client,InputStream in,OutputStream out,InetSocketAddress destination)throws IOException{
        reply(out,0);client.setSoTimeout(10000);
        DataInputStream request=new DataInputStream(in);DataOutputStream response=new DataOutputStream(out);
        while(!closed){
            int size;try{size=request.readUnsignedShort();}catch(EOFException done){return;}
            byte[] query=read(request,size),answer=resolveDns(query,destination);
            response.writeShort(answer.length);response.write(answer);response.flush();
        }
    }
    private byte[] resolveDns(byte[] query,InetSocketAddress destination)throws IOException{
        try{
            byte[] filtered=SubscriptionDns.familyReply(query,dnsStrategy);
            if(filtered!=null){
                emit("DNS family / "+dnsStrategy,"noVPN · DNS · семейство адресов ограничено: "+dnsStrategy,30000);
                return filtered;
            }
            byte[] answer=dnsEndpoint==null?resolver.exchangePhysicalTcp(destination,query):resolver.exchangeWire(dnsEndpoint,query);
            dnsEvidence(answer,dnsEndpoint==null?"TCP "+destination.getAddress().getHostAddress()+":"+destination.getPort():dnsEndpoint.type.toUpperCase(Locale.ROOT)+" "+dnsEndpoint.host+":"+dnsEndpoint.port);
            return answer;
        }
        catch(IOException failure){report("DNS",dnsRoute(),null,failure);return SubscriptionDns.failureReply(query);}
        catch(RuntimeException failure){
            // Cancellation can race with disposal of the old OkHttp dispatcher.
            // A background DNS thread must not terminate the application.
            if(closed)throw new IOException("DNS stopped",failure);
            report("DNS",dnsRoute(),null,failure);return SubscriptionDns.failureReply(query);
        }
    }
    private void replyDnsUdp(DatagramSocket local,InetSocketAddress sender,byte[] data,int offset,byte[] answer)throws IOException{
        byte[] result=Arrays.copyOf(data,offset+answer.length);System.arraycopy(answer,0,result,offset,answer.length);
        if(!closed&&!local.isClosed()&&result.length<=65507)local.send(new DatagramPacket(result,result.length,sender));
    }
    private static int payloadOffset(byte[] frame)throws IOException{
        if(frame.length<7)throw new IOException("SOCKS UDP header");
        int type=frame[3]&255;
        int n=type==1?10:type==4?22:type==3?7+(frame[4]&255):-1;
        if(n<0||n>frame.length)throw new IOException("SOCKS UDP header");
        return n;
    }
    private static byte[] numericFrame(byte[] original,int offset,InetSocketAddress destination)throws IOException{
        byte[] ip=destination.getAddress().getAddress();
        ByteArrayOutputStream out=new ByteArrayOutputStream(original.length+16);
        out.write(original,0,3);out.write(ip.length==4?1:4);out.write(ip);
        out.write(destination.getPort()>>8);out.write(destination.getPort());
        out.write(original,offset,original.length-offset);return out.toByteArray();
    }
    private boolean familyAllowed(InetAddress ip){
        return ip==null||ipMode==ConnectionSettings.IpMode.DUAL||
            (ipMode==ConnectionSettings.IpMode.IPV4?ip instanceof Inet4Address:ip instanceof Inet6Address);
    }
    private boolean isDns(InetSocketAddress destination){
        return destination.getPort()==53&&(dnsEndpoint!=null||resolvers.contains(destination.getAddress()));
    }
    private InetSocketAddress resolved(InetSocketAddress dest,boolean dns)throws IOException{
        if(dest.getPort()==0)throw new IOException("SOCKS destination port");
        InetAddress[] found=dest.isUnresolved()?network.getAllByName(dest.getHostString()):new InetAddress[]{dest.getAddress()};
        for(InetAddress ip:found)if((dns||familyAllowed(ip))&&!ip.isAnyLocalAddress()&&!ip.isLoopbackAddress())
            return new InetSocketAddress(ip,dest.getPort());
        throw new IOException("SOCKS: no permitted destination");
    }
    private synchronized boolean register(DatagramSocket socket){
        if(closed){socket.close();return false;}datagrams.add(socket);return true;
    }
    private synchronized void release(DatagramSocket socket){if(socket!=null){datagrams.remove(socket);socket.close();}}
    /** A separate local UDP association to the chosen data hop. DNS does not
     * use this association, regardless of the configured application UDP policy. */
    private final class UdpHop implements AutoCloseable {
        final Socket control;
        final DatagramSocket data;
        UdpHop(Socket control,DatagramSocket data){this.control=control;this.data=data;}
        @Override public void close(){release(data);release(control);}
    }
    private UdpHop openUdpHop(DatagramSocket local,java.util.concurrent.atomic.AtomicReference<InetSocketAddress> peer)throws IOException{
        Socket control=new Socket(Proxy.NO_PROXY);
        if(!register(control))throw new IOException("SOCKS stopped");
        DatagramSocket data=null;
        boolean ready=false;
        try{
            control.connect(new InetSocketAddress("127.0.0.1",udp),3000);
            control.setSoTimeout(5000);
            InputStream in=control.getInputStream();OutputStream out=control.getOutputStream();
            int method=upstreamUser==null?0:2;
            out.write(new byte[]{5,1,(byte)method});out.flush();
            if(one(in)!=5||one(in)!=method)throw new IOException("SOCKS UDP authentication");
            if(method==2){
                byte[] u=upstreamUser.getBytes(StandardCharsets.US_ASCII),p=upstreamPass.getBytes(StandardCharsets.US_ASCII);
                if(u.length<1||u.length>255||p.length<1||p.length>255)throw new IOException("SOCKS upstream credentials");
                out.write(1);out.write(u.length);out.write(u);out.write(p.length);out.write(p);out.flush();
                if(one(in)!=1||one(in)!=0)throw new IOException("SOCKS UDP credentials");
            }
            data=new DatagramSocket(null);
            if(!register(data))throw new IOException("SOCKS stopped");
            data.bind(new InetSocketAddress("127.0.0.1",0));
            // Match the UDP ASSOCIATE handshake already verified by ByeDpiScanner.
            out.write(new byte[]{5,3,0,1,0,0,0,0,0,0});out.flush();
            byte[] response=frame(in);
            if(response[1]!=0||response[3]!=1||response.length!=10||response[4]!=127)
                throw new IOException("SOCKS UDP relay is not local");
            InetSocketAddress relay=address(response,3);
            if(relay.getPort()==0)throw new IOException("SOCKS UDP relay port");
            data.connect(relay);data.setSoTimeout(1000);control.setSoTimeout(0);
            final UdpHop hop=new UdpHop(control,data);
            Thread receive=new Thread(()->{
                byte[] buf=new byte[65507];
                try{
                    while(!closed&&!hop.data.isClosed()&&!local.isClosed()){
                        try{
                            DatagramPacket packet=new DatagramPacket(buf,buf.length);hop.data.receive(packet);
                            InetSocketAddress target=peer.get();
                            byte[] result=Arrays.copyOf(buf,packet.getLength());
                            if(target==null||result.length<7||result[0]!=0||result[1]!=0||result[2]!=0)continue;
                            try{payloadOffset(result);InetSocketAddress source=address(result,3);if(source.isUnresolved()||!familyAllowed(source.getAddress()))continue;}catch(IOException invalid){continue;}
                            local.send(new DatagramPacket(result,result.length,target));
                        }catch(SocketTimeoutException idle){}
                    }
                }catch(IOException stop){if(!hop.data.isClosed()&&!local.isClosed())report("UDP upstream receive",udpRoute(),null,stop);}finally{hop.close();}
            },"igla-hop-udp-receive");receive.setDaemon(true);receive.start();
            Thread monitor=new Thread(()->{
                try{while(in.read()!=-1){}}catch(IOException ignored){}finally{hop.close();}
            },"igla-hop-udp-control");monitor.setDaemon(true);monitor.start();
            ready=true;return hop;
        }finally{if(!ready){if(data!=null)release(data);release(control);}}
    }
    /** DNS always has its own protected route, even when data UDP is blocked
     * or delegated to a SOCKS hop. Never fall back from a failed hop to direct data. */
    private void splitUdp(Socket control,OutputStream out)throws IOException{
        DatagramSocket local=new DatagramSocket(null), remote=null;
        if(!register(local))return;
        UdpHop hop=null;
        long nextHopAttempt=0;
        try{
            local.bind(new InetSocketAddress("127.0.0.1",0));
            int p=local.getLocalPort();out.write(new byte[]{5,0,0,1,127,0,0,1,(byte)(p>>8),(byte)p});out.flush();
            control.setSoTimeout(0);local.setSoTimeout(1000);
            final java.util.concurrent.atomic.AtomicReference<InetSocketAddress> peer=new java.util.concurrent.atomic.AtomicReference<>();
            final Set<InetSocketAddress> allowed=Collections.synchronizedSet(new HashSet<>());
            Thread monitor=new Thread(()->{try{while(control.getInputStream().read()!=-1){}}catch(IOException ignored){}finally{local.close();}},"igla-local-udp-control");
            monitor.setDaemon(true);monitor.start();
            byte[] buf=new byte[65507];
            while(!closed&&!local.isClosed()){
                InetSocketAddress target=null;
                try{
                    DatagramPacket packet=new DatagramPacket(buf,buf.length);local.receive(packet);
                    InetSocketAddress sender=(InetSocketAddress)packet.getSocketAddress();
                    if(!sender.getAddress().isLoopbackAddress()||(peer.get()!=null&&!peer.get().equals(sender)))continue;
                    byte[] data=Arrays.copyOf(buf,packet.getLength());
                    if(data.length<7||data[0]!=0||data[1]!=0||data[2]!=0)continue;
                    InetSocketAddress dest=address(data,3);target=dest;boolean dns=isDns(dest);
                    if(udp==BLOCK&&!dns){
                        if(dest.getAddress()!=null)quicEvidence("запрещён настройкой",dest);
                        continue;
                    }
                    int offset=payloadOffset(data);
                    if(!dns&&!familyAllowed(dest.getAddress())){
                        quicEvidence("семейство IP запрещено: "+ipMode,dest);continue;
                    }
                    if(dns){
                        byte[] filtered=SubscriptionDns.familyReply(Arrays.copyOfRange(data,offset,data.length),dnsStrategy);
                        if(filtered!=null){
                            peer.compareAndSet(null,sender);replyDnsUdp(local,sender,data,offset,filtered);
                            emit("DNS family / "+dnsStrategy,"noVPN · DNS · семейство адресов ограничено: "+dnsStrategy,30000);
                            continue;
                        }
                    }
                    if(dns&&dnsEndpoint!=null){
                        peer.compareAndSet(null,sender);
                        byte[] query=Arrays.copyOfRange(data,offset,data.length);
                        try{dnsWorkers.execute(()->{
                            try{if(!closed&&!local.isClosed())replyDnsUdp(local,sender,data,offset,resolveDns(query,null));}
                            catch(IOException failure){if(!local.isClosed())report("DNS UDP reply",dnsRoute(),null,failure);}
                        });}catch(java.util.concurrent.RejectedExecutionException busy){
                            if(!closed){report("DNS queue",dnsRoute(),null,busy);replyDnsUdp(local,sender,data,offset,SubscriptionDns.failureReply(query));}
                        }
                        continue;
                    }
                    if(dnsEndpoint!=null&&dest.isUnresolved())continue;
                    if(!dns&&udp>0){
                        byte[] hopFrame=dest.isUnresolved()?numericFrame(data,offset,resolved(dest,false)):data;
                        peer.compareAndSet(null,sender);
                        if(hop==null||hop.data.isClosed()){
                            if(System.nanoTime()<nextHopAttempt)continue;
                            if(hop!=null)hop.close();
                            nextHopAttempt=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(1);
                            hop=openUdpHop(local,peer);
                        }
                        hop.data.send(new DatagramPacket(hopFrame,hopFrame.length));
                        if(dest.getAddress()!=null)quicEvidence("отправлен",dest);
                        continue;
                    }
                    dest=resolved(dest,dns);
                    if(remote==null||remote.isClosed()){
                        release(remote);remote=null;allowed.clear();
                        remote=openDirectUdp(local,peer,allowed);
                    }
                    if(allowed.size()>=256&&!allowed.contains(dest))continue;
                    peer.compareAndSet(null,sender);allowed.add(dest);
                    remote.send(new DatagramPacket(data,offset,data.length-offset,dest));
                    if(!dns)quicEvidence("отправлен",dest);
                }catch(SocketTimeoutException idle){}catch(IOException invalid){if(local.isClosed())break;report(target!=null&&target.getPort()==443?"UDP 443 / QUIC":"UDP send/associate",target!=null&&isDns(target)?dnsRoute():udpRoute(),target,invalid);}
            }
        }finally{if(hop!=null)hop.close();release(local);release(remote);}
    }
    /** Direct UDP is opened lazily; a failed physical socket must not kill DNS or a hop. */
    private DatagramSocket openDirectUdp(DatagramSocket local,java.util.concurrent.atomic.AtomicReference<InetSocketAddress> peer,Set<InetSocketAddress> allowed)throws IOException{
        final DatagramSocket remote=new DatagramSocket(null);
        if(!register(remote))throw new IOException("SOCKS stopped");
        boolean ready=false;
        try{
            LocalPhysicalSockets.prepare(service,network,remote);
            if(!remote.isBound())remote.bind(new InetSocketAddress(0));
            remote.setSoTimeout(1000);
            Thread receive=new Thread(()->{
                byte[] buf=new byte[65507];
                while(!closed&&!local.isClosed()&&!remote.isClosed()){
                    try{
                        DatagramPacket packet=new DatagramPacket(buf,buf.length);remote.receive(packet);
                        InetSocketAddress source=(InetSocketAddress)packet.getSocketAddress(),target=peer.get();
                        if(target==null||!allowed.contains(source))continue;
                        byte[] ip=source.getAddress().getAddress();
                        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
                        bytes.write(new byte[]{0,0,0,(byte)(ip.length==4?1:4)});bytes.write(ip);
                        bytes.write(source.getPort()>>8);bytes.write(source.getPort());bytes.write(buf,0,packet.getLength());
                        byte[] result=bytes.toByteArray();
                        if(result.length<=65507){
                            local.send(new DatagramPacket(result,result.length,target));
                            if(isDns(source))dnsEvidence(Arrays.copyOf(buf,packet.getLength()),"UDP "+source.getAddress().getHostAddress()+":"+source.getPort());
                            else quicEvidence("получен ответ",source);
                        }
                    }catch(SocketTimeoutException idle){}catch(IOException stop){
                        if(!closed&&!remote.isClosed()&&!local.isClosed())report("UDP receive","Direct",null,stop);
                        remote.close();break;
                    }
                }
            },"igla-local-udp-receive");receive.setDaemon(true);receive.start();
            ready=true;return remote;
        }finally{if(!ready)release(remote);}
    }
    private void pump(Socket src,Socket dst,String phase,String route,InetSocketAddress target){
        byte[] bytes=new byte[16384];
        try{
            InputStream in=src.getInputStream();OutputStream out=dst.getOutputStream();int n;
            LocalDnsEvidence.Tcp trace="TCP download".equals(phase)&&"DNS сети".equals(route)&&target!=null&&target.getAddress()!=null
                ?new LocalDnsEvidence.Tcp():null;
            while((n=in.read(bytes))>=0)if(n>0){
                out.write(bytes,0,n);out.flush();
                if(trace!=null)trace.accept(bytes,n,answer->dnsEvidence(answer,"TCP "+target.getAddress().getHostAddress()+":"+target.getPort()));
            }
            // A peer may close between EOF and the FIN. This is not a failed download.
            if(!dst.isClosed()&&!dst.isOutputShutdown())try{dst.shutdownOutput();}
            catch(IOException shutdown){
                String reason=connectionReason(shutdown);
                if(!dst.isClosed()&&!src.isClosed()&&!"ENOTCONN".equals(reason)&&!"EPIPE".equals(reason)&&!"broken pipe".equals(reason))report(phase+" half-close",route,target,shutdown);
                quiet(src);quiet(dst);
            }
        }catch(IOException e){if(!src.isClosed()&&!dst.isClosed())report(phase,route,target,e);quiet(src);quiet(dst);}
    }
    @Override public void close(){
        final List<Socket> oldSockets;
        final List<DatagramSocket> oldDatagrams;
        synchronized(this){
            if(closed)return;closed=true;
            oldSockets=new ArrayList<>(sockets);sockets.clear();
            oldDatagrams=new ArrayList<>(datagrams);datagrams.clear();
        }
        // No resource cancellation while holding the registration monitor.
        try{listener.close();}catch(IOException ignored){}
        for(Socket socket:oldSockets)quiet(socket);
        for(DatagramSocket socket:oldDatagrams)socket.close();
        try{if(dnsWorkers!=null)dnsWorkers.shutdownNow();}
        finally{if(resolver!=null)resolver.close();}
    }
    /** Called only on the service's serial worker, never on the UI thread. */
    void awaitStopped()throws IOException{
        if(!closed)throw new IOException("SOCKS: shutdown not requested");
        try{
            long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(8);
            if(dnsWorkers!=null&&!dnsWorkers.awaitTermination(8,java.util.concurrent.TimeUnit.SECONDS))
                throw new IOException("SOCKS: DNS workers did not stop");
            long left=Math.max(0,deadline-System.nanoTime());
            if(!slots.tryAcquire(48,left,java.util.concurrent.TimeUnit.NANOSECONDS))
                throw new IOException("SOCKS: sessions did not stop");
            slots.release(48);
        }catch(InterruptedException cancelled){
            Thread.currentThread().interrupt();throw new IOException("SOCKS shutdown interrupted",cancelled);
        }
    }
}
