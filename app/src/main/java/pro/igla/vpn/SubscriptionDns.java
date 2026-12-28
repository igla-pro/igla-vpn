package pro.igla.vpn;

import android.net.Network;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.net.ssl.*;
import okhttp3.*;

/** DNS policy for HTTPS subscription requests. A custom source is never
 * retried using the system resolver. The HTTP origin still undergoes the
 * existing public-address and certificate checks. */
final class SubscriptionDns implements okhttp3.Dns {
    private final DnsSettings settings;
    private final Network network;
    private final TunnelService service;
    private final int socksPort;
    private final boolean pooled;
    private OkHttpClient dohClient;
    private String dohAddress;
    private boolean closed;
    private final Set<Closeable> activeSockets=Collections.newSetFromMap(new WeakHashMap<>());
    private final Set<Call> activeCalls=new HashSet<>();
    private synchronized <T extends Closeable> T track(T socket)throws IOException{
        if(closed){socket.close();throw new IOException("DNS stopped");}
        if(pooled)activeSockets.add(socket);
        return socket;
    }
    private synchronized void checkOpen()throws IOException{if(closed)throw new IOException("DNS stopped");}
    private synchronized Call startCall(OkHttpClient client,Request request)throws IOException{
        checkOpen();Call call=client.newCall(request);if(pooled)activeCalls.add(call);return call;
    }
    private synchronized void finishCall(Call call){activeCalls.remove(call);}

    SubscriptionDns(DnsSettings settings,Network network){this(settings,network,null);}
    SubscriptionDns(DnsSettings settings,Network network,TunnelService service){this(settings,network,service,0);}
    SubscriptionDns(DnsSettings settings,Network network,TunnelService service,int socksPort){this(settings,network,service,socksPort,false);}
    SubscriptionDns(DnsSettings settings,Network network,TunnelService service,int socksPort,boolean pooled){this.settings=settings;this.network=network;this.service=service;this.socksPort=socksPort;this.pooled=pooled;}
    private Proxy dnsProxy(){return socksPort>0?new Proxy(Proxy.Type.SOCKS,new InetSocketAddress("127.0.0.1",socksPort)):Proxy.NO_PROXY;}
    private Socket physicalSocket()throws IOException{
        if(service==null)return network==null?new Socket(Proxy.NO_PROXY):network.getSocketFactory().createSocket();
        Socket socket=track(new Socket(Proxy.NO_PROXY));
        try{LocalPhysicalSockets.prepare(service,network,socket);return socket;}
        catch(IOException|RuntimeException failure){try{socket.close();}catch(IOException ignored){}throw failure;}
    }
    private javax.net.SocketFactory physicalFactory(){
        return new javax.net.SocketFactory(){
            @Override public Socket createSocket()throws IOException{return physicalSocket();}
            @Override public Socket createSocket(String host,int port)throws IOException{throw new IOException("DNS: route required");}
            @Override public Socket createSocket(String host,int port,InetAddress local,int localPort)throws IOException{throw new IOException("DNS: route required");}
            @Override public Socket createSocket(InetAddress host,int port)throws IOException{throw new IOException("DNS: route required");}
            @Override public Socket createSocket(InetAddress host,int port,InetAddress local,int localPort)throws IOException{throw new IOException("DNS: route required");}
        };
    }
    @Override public List<InetAddress> lookup(String hostname)throws UnknownHostException{
        try{
            if(settings==null)return network==null?okhttp3.Dns.SYSTEM.lookup(hostname):Arrays.asList(network.getAllByName(hostname));
            String host=IDN.toASCII(hostname).toLowerCase(Locale.ROOT);
            List<String> overrides=settings.hosts.get(host);
            List<InetAddress> result=new ArrayList<>();
            if(overrides!=null){for(String v:overrides)result.add(InetAddress.getByName(v));}
            else if(settings.vpnSource==DnsSettings.Source.NETWORK||settings.vpnSource==DnsSettings.Source.AUTO){
                result.addAll(network==null?okhttp3.Dns.SYSTEM.lookup(hostname):Arrays.asList(network.getAllByName(hostname)));
            }else{
                if(settings.vpnSource==DnsSettings.Source.VPN)throw new IOException("DNS VPN недоступен для локальной загрузки");
                DnsSettings.Endpoint ep=settings.vpnEndpoint();
                if(settings.strategy!=DnsSettings.Strategy.IPV6)result.addAll(query(ep,host,1));
                if(settings.strategy!=DnsSettings.Strategy.IPV4)result.addAll(query(ep,host,28));
            }
            result.removeIf(ip->settings.strategy==DnsSettings.Strategy.IPV4&&!(ip instanceof Inet4Address)||
                settings.strategy==DnsSettings.Strategy.IPV6&&!(ip instanceof Inet6Address));
            if(result.isEmpty())throw new UnknownHostException(hostname);
            return result;
        }catch(IOException|IllegalArgumentException e){
            UnknownHostException failure=new UnknownHostException("DNS профиля: "+e.getClass().getSimpleName());
            failure.initCause(e);throw failure;
        }
    }
    private List<InetAddress> query(DnsSettings.Endpoint endpoint,String host,int type)throws IOException{
        byte[] req=request(host,type);
        return parse(req,exchangeWire(endpoint,req),type);
    }
    private synchronized OkHttpClient doh(DnsSettings.Endpoint endpoint,InetAddress server)throws IOException{
        if(closed)throw new IOException("DNS stopped");
        if(pooled&&dohClient!=null){
            if(!endpoint.address().equals(dohAddress))throw new IOException("DNS endpoint changed");
            return dohClient;
        }
        OkHttpClient.Builder b=new OkHttpClient.Builder().proxy(dnsProxy()).followRedirects(false)
            .followSslRedirects(false).retryOnConnectionFailure(false).callTimeout(6,java.util.concurrent.TimeUnit.SECONDS)
            .dns(h->{if(!h.equalsIgnoreCase(endpoint.host))throw new UnknownHostException(h);return Collections.singletonList(server);});
        if(socksPort==0){if(service!=null)b.socketFactory(physicalFactory());else if(network!=null)b.socketFactory(network.getSocketFactory());}
        OkHttpClient client=b.build();
        if(pooled){dohClient=client;dohAddress=endpoint.address();}
        return client;
    }
    synchronized void close(){
        closed=true;
        for(Call call:activeCalls)call.cancel();activeCalls.clear();
        for(Closeable socket:activeSockets)try{socket.close();}catch(IOException ignored){}
        activeSockets.clear();
        if(dohClient!=null){
            dohClient.dispatcher().cancelAll();dohClient.connectionPool().evictAll();
            dohClient.dispatcher().executorService().shutdownNow();dohClient=null;
        }
    }
    /** A local SERVFAIL retains the transaction and question, never switches resolver. */
    static byte[] failureReply(byte[] req)throws IOException{
        if(req.length<12||u16(req,4)!=1||(req[2]&128)!=0)throw new IOException("DNS malformed question");
        int end=skipName(req,12)+4;
        if(end>req.length)throw new IOException("DNS malformed question");
        byte[] response=Arrays.copyOf(req,end);
        response[2]=(byte)((req[2]&0x79)|0x80);
        response[3]=(byte)((req[3]&0x10)|0x82);
        Arrays.fill(response,6,12,(byte)0);
        return response;
    }
    /** NODATA for an address family disabled by the local DNS policy. Never
     * rewrite upstream signed records or claim DNSSEC authentication locally. */
    static byte[] familyReply(byte[] req,DnsSettings.Strategy strategy)throws IOException{
        if(strategy==DnsSettings.Strategy.AUTO||req.length<12||u16(req,4)!=1||(req[2]&0xf8)!=0)return null;
        int end=skipName(req,12);
        int type=u16(req,end),clazz=u16(req,end+2);
        if(clazz!=1||!(strategy==DnsSettings.Strategy.IPV4&&type==28||strategy==DnsSettings.Strategy.IPV6&&type==1))return null;
        // A synthesized question must not contain compression pointers into removed records.
        for(int p=12;p<end;){int n=req[p++]&255;if(n==0)break;if(n>63||p+n>end)throw new IOException("DNS compressed question");p+=n;}
        byte[] answer=failureReply(req);answer[3]=(byte)(answer[3]&0xf0);return answer;
    }
    /** Network DNS over TCP: use the actual captured resolver address, including its scope. */
    byte[] exchangePhysicalTcp(InetSocketAddress server,byte[] req)throws IOException{
        checkOpen();
        try(Socket socket=physicalSocket()){
            socket.connect(server,4000);socket.setSoTimeout(4000);
            byte[] reply=exchange(socket,req);
            if(reply.length<12||u16(req,0)!=u16(reply,0)||(reply[2]&128)==0)throw new IOException("DNS response mismatch");
            return reply;
        }
    }
    byte[] exchangeWire(DnsSettings.Endpoint endpoint,byte[] req)throws IOException{
        if(req.length<12||req.length>65535)throw new IOException("DNS query length");
        checkOpen();
        byte[] reply;
        // Resolve only the resolver endpoint on the captured physical network (bootstrap).
        InetAddress server=network==null?InetAddress.getByName(endpoint.host):network.getByName(endpoint.host);
        if("https".equals(endpoint.type)){
            OkHttpClient client=doh(endpoint,server);
            Call call=startCall(client,new Request.Builder().url(endpoint.address())
                .header("Accept","application/dns-message").post(RequestBody.create(MediaType.parse("application/dns-message"),req)).build());
            try(Response response=call.execute()){
                if(!response.isSuccessful())throw new IOException("DoH HTTP "+response.code());
                if(response.body()==null||response.body().contentLength()>65535)throw new IOException("DoH response");
                try(InputStream in=response.body().byteStream()){reply=readBounded(in,65535);}
            }finally{finishCall(call);if(!pooled){client.connectionPool().evictAll();client.dispatcher().executorService().shutdown();}}
        }else if("udp".equals(endpoint.type)){
            try(DatagramSocket socket=track(new DatagramSocket(null))){
                if(service!=null)LocalPhysicalSockets.prepare(service,network,socket);
                else if(network!=null)network.bindSocket(socket);
                socket.connect(server,endpoint.port);socket.setSoTimeout(4000);
                socket.send(new DatagramPacket(req,req.length));
                DatagramPacket packet=new DatagramPacket(new byte[65535],65535);socket.receive(packet);
                reply=Arrays.copyOf(packet.getData(),packet.getLength());
            }
            if(reply.length>=12&&(reply[2]&2)!=0)reply=tcp(endpoint,server,req,false);
        }else reply=tcp(endpoint,server,req,"tls".equals(endpoint.type));
        if(reply.length<12||u16(req,0)!=u16(reply,0)||(reply[2]&128)==0)throw new IOException("DNS response mismatch");
        return reply;
    }
    private byte[] tcp(DnsSettings.Endpoint ep,InetAddress server,byte[] req,boolean tls)throws IOException{
        // UDP DNS uses its own protected physical socket, including TCP on truncation.
        // Explicit TCP/DoT and HTTPS use the selected ByeDPI TCP hop when present.
        try(Socket raw=socksPort>0&&!"udp".equals(ep.type)?track(new Socket(dnsProxy())):physicalSocket()){
            raw.connect(new InetSocketAddress(server,ep.port),4000);raw.setSoTimeout(4000);
            if(tls){
                SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
                try(SSLSocket socket=(SSLSocket)factory.createSocket(raw,ep.host,ep.port,false)){
                    SSLParameters parameters=socket.getSSLParameters();parameters.setEndpointIdentificationAlgorithm("HTTPS");
                    socket.setSSLParameters(parameters);socket.startHandshake();return exchange(socket,req);
                }
            }
            return exchange(raw,req);
        }
    }
    private static byte[] exchange(Socket socket,byte[] req)throws IOException{
        DataOutputStream out=new DataOutputStream(socket.getOutputStream());
        out.writeShort(req.length);out.write(req);out.flush();
        DataInputStream in=new DataInputStream(socket.getInputStream());byte[] reply=new byte[in.readUnsignedShort()];in.readFully(reply);return reply;
    }
    private static byte[] readBounded(InputStream in,int max)throws IOException{
        ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] buf=new byte[4096];int n;
        while((n=in.read(buf))!=-1){if(out.size()+n>max)throw new IOException("DNS response too large");out.write(buf,0,n);}return out.toByteArray();
    }
    static byte[] request(String host,int type)throws IOException{
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();DataOutputStream out=new DataOutputStream(bytes);
        out.writeShort(new java.security.SecureRandom().nextInt(65536));out.writeShort(0x0100);out.writeShort(1);out.writeShort(0);out.writeShort(0);out.writeShort(0);
        if(host.length()>253)throw new IOException("DNS name too long");
        for(String l:host.split("\\.")){byte[] label=l.getBytes(StandardCharsets.US_ASCII);if(label.length==0||label.length>63)throw new IOException("DNS label");out.writeByte(label.length);out.write(label);}
        out.writeByte(0);out.writeShort(type);out.writeShort(1);return bytes.toByteArray();
    }
    private static int u16(byte[] data,int pos)throws IOException{
        if(pos<0||pos+2>data.length)throw new IOException("DNS response truncated");
        return ((data[pos]&255)<<8)|(data[pos+1]&255);
    }
    private static int skipName(byte[] data,int pos)throws IOException{
        for(int i=0;i<128;i++){
            if(pos>=data.length)throw new IOException("DNS name truncated");
            int n=data[pos++]&255;if(n==0)return pos;
            if((n&192)==192){if(pos>=data.length||(((n&63)<<8)|(data[pos]&255))>=data.length)throw new IOException("DNS pointer");return pos+1;}
            if(n>63||pos+n>data.length)throw new IOException("DNS label");pos+=n;
        }
        throw new IOException("DNS name too long");
    }
    static List<InetAddress> parse(byte[] req,byte[] reply,int type)throws IOException{
        if(reply.length<req.length||u16(req,0)!=u16(reply,0)||(reply[2]&128)==0||(reply[2]&2)!=0||
                u16(reply,4)!=1||!Arrays.equals(Arrays.copyOfRange(req,12,req.length),Arrays.copyOfRange(reply,12,req.length)))
            throw new IOException("DNS response mismatch");
        int code=reply[3]&15;if(code==3)return Collections.emptyList();if(code!=0)throw new IOException("DNS error");
        List<InetAddress> result=new ArrayList<>();int pos=req.length,answers=u16(reply,6);
        for(int i=0;i<answers;i++){
            pos=skipName(reply,pos);int answerType=u16(reply,pos),clazz=u16(reply,pos+2),len=u16(reply,pos+8);pos+=10;
            if(pos+len>reply.length)throw new IOException("DNS answer truncated");
            if(clazz==1&&answerType==type&&(type==1&&len==4||type==28&&len==16))result.add(InetAddress.getByAddress(Arrays.copyOfRange(reply,pos,pos+len)));
            pos+=len;
        }
        return result;
    }
}
