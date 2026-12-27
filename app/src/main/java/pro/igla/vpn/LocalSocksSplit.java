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
    private final ConnectionSettings.IpMode ipMode;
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
        if(tcp<0||tcp>65535||udp<BLOCK||udp>65535||(service==null&&(tcp<1||udp<1))||(service!=null&&network==null))throw new IOException("SOCKS: invalid local routes");
        this.tcp=tcp;this.udp=udp;this.service=service;this.network=network;this.resolvers=new HashSet<>(resolvers);this.ipMode=ipMode;this.upstreamUser=upstreamUser;this.upstreamPass=upstreamPass;this.dnsEndpoint=dnsEndpoint;this.dnsViaByeDpi=dnsViaByeDpi;
        listener=new ServerSocket();
        try{listener.bind(new InetSocketAddress("127.0.0.1",0),16);}
        catch(IOException e){listener.close();throw e;}
        Thread accept=new Thread(this::accept,"igla-socks-split");accept.setDaemon(true);accept.start();
    }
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
        try{
            client.setSoTimeout(10000);InputStream in=client.getInputStream();OutputStream out=client.getOutputStream();
            authenticate(in,out);
            byte[] request=frame(in);int cmd=request[1]&255;
            if(cmd!=1&&cmd!=3){reply(out,7);return;}
            InetSocketAddress destination=address(request,3);
            boolean dns=cmd==1&&isDns(destination);
            if(service!=null&&cmd==3){splitUdp(client,out);return;}
            if(dns&&dnsEndpoint!=null){dnsTcp(client,in,out);return;}
            // HEV supplies IP destinations. Do not resolve unexpected domain requests
            // using the system resolver when a custom DNS is selected.
            if(dnsEndpoint!=null&&destination.isUnresolved()){reply(out,4);return;}
            if(service!=null&&cmd==1&&(tcp==DIRECT||dns)){
                upstream=new Socket(Proxy.NO_PROXY);if(!register(upstream))return;
                if(!service.protect(upstream))throw new IOException("SOCKS: protect TCP failed");
                network.bindSocket(upstream);
                upstream.connect(resolved(destination,dns),6000);
                reply(out,0);
                client.setSoTimeout(300000);upstream.setSoTimeout(300000);
                final Socket remote=upstream;
                reverse=new Thread(()->pump(remote,client),"igla-socks-reverse");reverse.setDaemon(true);reverse.start();
                pump(client,remote);reverse.join();return;
            }
            if(service!=null&&cmd==1&&!familyAllowed(destination.getAddress())){reply(out,2);return;}
            upstream=new Socket();if(!register(upstream))return;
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
            out.write(response);out.flush();if(response[1]!=0)return;
            client.setSoTimeout(300000);upstream.setSoTimeout(300000);
            final Socket remote=upstream;
            reverse=new Thread(()->pump(remote,client),"igla-socks-reverse");reverse.setDaemon(true);reverse.start();
            pump(client,remote);
            // Preserve TCP half-close; an error or stop closes both sockets.
            reverse.join();
        }catch(IOException failure){/* No alternate outbound. */}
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
    private void dnsTcp(Socket client,InputStream in,OutputStream out)throws IOException{
        reply(out,0);client.setSoTimeout(10000);
        DataInputStream request=new DataInputStream(in);DataOutputStream response=new DataOutputStream(out);
        SubscriptionDns resolver=dnsResolver();
        while(!closed){
            int size;try{size=request.readUnsignedShort();}catch(EOFException done){return;}
            byte[] query=read(request,size),answer=resolver.exchangeWire(dnsEndpoint,query);
            response.writeShort(answer.length);response.write(answer);response.flush();
        }
    }
    private SubscriptionDns dnsResolver(){return new SubscriptionDns(null,network,service,dnsViaByeDpi?tcp:0);}
    private static int payloadOffset(byte[] frame)throws IOException{
        if(frame.length<7)throw new IOException("SOCKS UDP header");
        int type=frame[3]&255;
        int n=type==1?10:type==4?22:type==3?7+(frame[4]&255):-1;
        if(n<0||n>frame.length)throw new IOException("SOCKS UDP header");
        return n;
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
    private synchronized void release(DatagramSocket socket){datagrams.remove(socket);socket.close();}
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
            int port=data.getLocalPort();
            out.write(new byte[]{5,3,0,1,127,0,0,1,(byte)(port>>8),(byte)port});out.flush();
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
                            try{payloadOffset(result);address(result,3);}catch(IOException invalid){continue;}
                            local.send(new DatagramPacket(result,result.length,target));
                        }catch(SocketTimeoutException idle){}
                    }
                }catch(IOException stop){}finally{hop.close();}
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
        DatagramSocket local=new DatagramSocket(null), remote=new DatagramSocket(null);
        if(!register(local)){remote.close();return;}
        if(!register(remote)){release(local);return;}
        UdpHop hop=null;
        long nextHopAttempt=0;
        try{
            local.bind(new InetSocketAddress("127.0.0.1",0));
            if(!service.protect(remote))throw new IOException("SOCKS: protect UDP failed");
            network.bindSocket(remote);if(!remote.isBound())remote.bind(new InetSocketAddress(0));
            int p=local.getLocalPort();out.write(new byte[]{5,0,0,1,127,0,0,1,(byte)(p>>8),(byte)p});out.flush();
            control.setSoTimeout(0);local.setSoTimeout(1000);remote.setSoTimeout(1000);
            final java.util.concurrent.atomic.AtomicReference<InetSocketAddress> peer=new java.util.concurrent.atomic.AtomicReference<>();
            final Set<InetSocketAddress> allowed=Collections.synchronizedSet(new HashSet<>());
            Thread receive=new Thread(()->{
                byte[] buf=new byte[65507];
                while(!closed&&!remote.isClosed()){
                    try{
                        DatagramPacket packet=new DatagramPacket(buf,buf.length);remote.receive(packet);
                        InetSocketAddress source=(InetSocketAddress)packet.getSocketAddress(),target=peer.get();
                        if(target==null||!allowed.contains(source))continue;
                        byte[] ip=source.getAddress().getAddress();
                        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
                        bytes.write(new byte[]{0,0,0,(byte)(ip.length==4?1:4)});bytes.write(ip);
                        bytes.write(source.getPort()>>8);bytes.write(source.getPort());bytes.write(buf,0,packet.getLength());
                        byte[] result=bytes.toByteArray();
                        if(result.length<=65507)local.send(new DatagramPacket(result,result.length,target));
                    }catch(SocketTimeoutException idle){}catch(IOException stop){break;}
                }
            },"igla-local-udp-receive");receive.setDaemon(true);receive.start();
            Thread monitor=new Thread(()->{try{while(control.getInputStream().read()!=-1){}}catch(IOException ignored){}finally{local.close();remote.close();}},"igla-local-udp-control");
            monitor.setDaemon(true);monitor.start();
            byte[] buf=new byte[65507];
            while(!closed&&!local.isClosed()){
                try{
                    DatagramPacket packet=new DatagramPacket(buf,buf.length);local.receive(packet);
                    InetSocketAddress sender=(InetSocketAddress)packet.getSocketAddress();
                    if(!sender.getAddress().isLoopbackAddress()||(peer.get()!=null&&!peer.get().equals(sender)))continue;
                    byte[] data=Arrays.copyOf(buf,packet.getLength());
                    if(data.length<7||data[0]!=0||data[1]!=0||data[2]!=0)continue;
                    InetSocketAddress dest=address(data,3);boolean dns=isDns(dest);
                    if(udp==BLOCK&&!dns)continue;
                    int offset=payloadOffset(data);
                    if(dns&&dnsEndpoint!=null){
                        peer.compareAndSet(null,sender);
                        byte[] answer=dnsResolver().exchangeWire(dnsEndpoint,Arrays.copyOfRange(data,offset,data.length));
                        byte[] result=Arrays.copyOf(data,offset+answer.length);System.arraycopy(answer,0,result,offset,answer.length);
                        if(result.length<=65507)local.send(new DatagramPacket(result,result.length,sender));continue;
                    }
                    if(dnsEndpoint!=null&&dest.isUnresolved())continue;
                    if(!dns&&udp>0){
                        if(!familyAllowed(dest.getAddress()))continue;
                        peer.compareAndSet(null,sender);
                        if(hop==null||hop.data.isClosed()){
                            if(System.nanoTime()<nextHopAttempt)continue;
                            if(hop!=null)hop.close();
                            nextHopAttempt=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(1);
                            hop=openUdpHop(local,peer);
                        }
                        hop.data.send(new DatagramPacket(data,data.length));continue;
                    }
                    dest=resolved(dest,dns);
                    if(allowed.size()>=256&&!allowed.contains(dest))continue;
                    peer.compareAndSet(null,sender);allowed.add(dest);
                    remote.send(new DatagramPacket(data,offset,data.length-offset,dest));
                }catch(SocketTimeoutException idle){}catch(IOException invalid){if(local.isClosed()||remote.isClosed())break;}
            }
        }finally{if(hop!=null)hop.close();release(local);release(remote);}
    }
    private static void pump(Socket src,Socket dst){
        byte[] bytes=new byte[16384];
        try{
            InputStream in=src.getInputStream();OutputStream out=dst.getOutputStream();int n;
            while((n=in.read(bytes))>=0)if(n>0){out.write(bytes,0,n);out.flush();}
            dst.shutdownOutput();
        }catch(IOException e){quiet(src);quiet(dst);}
    }
    @Override public synchronized void close(){
        if(closed)return;closed=true;
        try{listener.close();}catch(IOException ignored){}
        for(Socket socket:sockets)quiet(socket);sockets.clear();
        for(DatagramSocket socket:datagrams)socket.close();datagrams.clear();
    }
}
