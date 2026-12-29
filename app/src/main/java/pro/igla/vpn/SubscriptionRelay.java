package pro.igla.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.SocketFactory;

/** Authenticated ordered TCP stream over HTTPS POST or DNS TXT.
 * The inner HTTPS connection is still made and verified by OkHttp.
 * No direct origin DNS/connect, no fallback, no arbitrary destination. */
final class SubscriptionRelay implements AutoCloseable {
    private static final int HEADER=22, TAG=16, API_CHUNK=8192, ICMP_CHUNK=1350, MASQUE_CHUNK=1024, DNS_UP=48, DNS_DOWN=128, NONCE=12;
    private static final SecureRandom RANDOM=new SecureRandom();
    private static final byte[] LOCAL_ADDRESS={127,0,0,1};
    private static final InetAddress ROUTE_ADDRESS;
    static {
        try{ROUTE_ADDRESS=InetAddress.getByAddress(new byte[]{(byte)192,0,2,1});}
        catch(UnknownHostException impossible){throw new AssertionError(impossible);}
    }
    final Context context;final Network network;final RelaySettings settings;
    final TunnelService service; // non-null only for the protected VPN ingress
    final Subscription.Cancellation cancellation;final boolean dns,icmp,masque,turn,rtc;
    final byte[] key,localToken=new byte[32];
    final ServerSocket listener;final okhttp3.OkHttpClient api;
    final InetAddress resolver;
    final CloudRelay cloud;
    private DnsttCarrier dnstt;
    private final TurnRelayEndpoint turnEndpoint;
    private final Set<NativeTurnTcp> tcpStreams=ConcurrentHashMap.newKeySet();
    private final Map<String,Boolean> turnModes=new ConcurrentHashMap<>();
    final ExecutorService workers=Executors.newFixedThreadPool(12,r->{Thread t=new Thread(r,"igla-relay-stream");t.setDaemon(true);return t;});
    final Set<Socket> clients=ConcurrentHashMap.newKeySet();
    final Set<DatagramSocket> datagrams=ConcurrentHashMap.newKeySet();
    volatile boolean closed;
    private SubscriptionRelay(Context c,RelaySettings settings,Network preferred,Subscription.Cancellation cancel,TunnelService service)throws IOException{
        this.context=c.getApplicationContext();this.settings=settings;this.cancellation=cancel;this.service=service;
        cloud=CloudRelay.mode(settings.mode)?CloudRelay.parse(settings.mode,settings.endpoint):null;
        dns=RelaySettings.DNS.equals(settings.mode);icmp=RelaySettings.ICMP.equals(settings.mode);turn=RelaySettings.TURN.equals(settings.mode);rtc=RelaySettings.WEBRTC.equals(settings.mode);masque=RelaySettings.MASQUE.equals(settings.mode)||turn||rtc;key=settings.key();
        turnEndpoint=turn?TurnRelayEndpoint.parse(settings.endpoint):null;
        ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
        network=preferred==null?cm.getActiveNetwork():preferred;
        guard();RANDOM.nextBytes(localToken);
        if(RelaySettings.DNSTT.equals(settings.mode)){resolver=null;api=null;}
        else if(dns){
            LinkProperties lp=cm.getLinkProperties(network);
            List<InetAddress> addresses=lp==null?Collections.emptyList():lp.getDnsServers();
            if(addresses.isEmpty())throw new IOException("Relay: нет DNS обычной сети");
            resolver=addresses.get(0);
            api=null;
        }else if(icmp||masque){resolver=null;api=null;}
        else{
            resolver=null;
            URL endpoint=Subscription.validateUrl(cloud==null?settings.endpoint:"https://"+cloud.host+"/");
            if(endpoint.getHost().matches("[0-9.]+")&&!Subscription.publicAddress(InetAddress.getByName(endpoint.getHost())))
                throw new IOException("Relay: недопустимый адрес API");
            api=new okhttp3.OkHttpClient.Builder().socketFactory(service==null?network.getSocketFactory():protectedSockets())
                .dns(h->Subscription.checkedAddresses(h,name->Arrays.asList(network.getAllByName(name))))
                .proxy(Proxy.NO_PROXY).cookieJar(okhttp3.CookieJar.NO_COOKIES)
                .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
                .connectTimeout(8,TimeUnit.SECONDS).readTimeout(10,TimeUnit.SECONDS).callTimeout(12,TimeUnit.SECONDS).build();
        }
        listener=new ServerSocket();
        try{listener.bind(new InetSocketAddress(InetAddress.getByAddress(LOCAL_ADDRESS),0),4);}
        catch(IOException e){close();throw e;}
        if(RelaySettings.DNSTT.equals(settings.mode)){
            try{dnstt=new DnsttCarrier(context,service,network,settings,this::guard);}
            catch(IOException|RuntimeException e){close();throw e;}
        }
        Thread accept=new Thread(this::accept,"igla-relay-listener");accept.setDaemon(true);accept.start();
    }
    private void guard()throws IOException{
        if(closed)throw new IOException("Relay: остановлено");
        if(cancellation!=null)cancellation.check();
        ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
        NetworkCapabilities caps=network==null?null:cm.getNetworkCapabilities(network);
        if(caps==null||!(service==null?network.equals(cm.getActiveNetwork()):network.equals(service.coreUnderlyingNetwork()))||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))
            throw new IOException("Отключите VPN; требуется обычная сеть");
    }
    static Subscription.Result fetch(Context c,String address,RelaySettings cfg,Network network,Subscription.Cancellation cancel)throws IOException{
        URL url=Subscription.validateUrl(address);
        if(cfg==null)throw new IOException("Relay: параметры не заданы");
        final RelaySettings bound;
        try{bound=cfg.forSubscriptionTarget(url.getHost());}
        catch(IllegalArgumentException invalid){throw new IOException(invalid.getMessage(),invalid);}
        try(SubscriptionRelay tunnel=new SubscriptionRelay(c,bound,network,cancel,null)){
            if(bound.dynamicVpn)tunnel.verifyLocalCarrier();
            else if(tunnel.icmp||tunnel.masque||tunnel.cloud!=null)tunnel.verifyFixedCarrier();
            okhttp3.OkHttpClient client=new okhttp3.OkHttpClient.Builder()
                .dns(host->{if(!bound.origin.equalsIgnoreCase(host))throw new UnknownHostException("Relay: origin mismatch");return Collections.singletonList(ROUTE_ADDRESS);})
                .socketFactory(tunnel.sockets()).proxy(Proxy.NO_PROXY).cookieJar(okhttp3.CookieJar.NO_COOKIES)
                .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
                .connectTimeout(15,TimeUnit.SECONDS).readTimeout(30,TimeUnit.SECONDS).callTimeout(90,TimeUnit.SECONDS).build();
            try{
                Subscription.Result result=Subscription.fetchWithClient(address,url,client,cancel);tunnel.guard();return result;
            }finally{client.dispatcher().cancelAll();client.connectionPool().evictAll();client.dispatcher().executorService().shutdown();}
        }
    }
    static SubscriptionRelay vpn(TunnelService service,RelaySettings cfg,Network network)throws IOException{
        SubscriptionRelay relay=new SubscriptionRelay(service,cfg,network,null,service);
        try{if((relay.icmp||relay.masque||relay.cloud!=null)&&!relay.v2())relay.verifyFixedCarrier();return relay;}
        catch(IOException|RuntimeException failure){relay.close();throw failure;}
    }
    void verifyFixedCarrier()throws IOException{
        if(verifyTurnTcp())return;
        if(dnstt!=null){dnstt.verify();return;}
        byte[] id=new byte[16];RANDOM.nextBytes(id);ByteBuffer.wrap(id).putLong(System.currentTimeMillis()/1000);
        if(exchange(1,id,0,EMPTY,0)[1]!=0)throw new IOException("Relay: подключение к серверу не подтверждено");
        if(exchange(3,id,1,EMPTY,0)[1]!=1)throw new IOException("Relay: закрытие сессии не подтверждено");
    }
    // Confirm authenticated v2 carrier before establishing Android TUN.
    void verifyLocalCarrier()throws IOException{
        if(verifyTurnTcp())return;
        if(dnstt!=null){dnstt.verify();return;}
        if(!v2())throw new IOException("Relay: профиль v2 обязателен");
        byte[] id=new byte[16];RANDOM.nextBytes(id);ByteBuffer.wrap(id).putLong(System.currentTimeMillis()/1000);
        byte[] empty=new byte[0];
        if(exchange(1,id,0,empty,0)[1]!=0)throw new IOException("Relay: сервер не поддерживает локальный режим");
        int seq=0;
        if(settings.udp){
            try{
                if(exchange(9,id,++seq,empty,0)[1]!=0)throw new IOException("UDP unavailable");
            }catch(IOException unavailable){
                // A legacy server may reject op 9 without consuming its sequence.
                try{if(exchange(3,id,seq,empty,0)[1]!=1)exchange(3,id,seq+1,empty,0);}catch(IOException ignored){}
                throw new IOException("Relay: сервер не подтвердил поддержку UDP",unavailable);
            }
        }
        if(exchange(3,id,++seq,empty,0)[1]!=1)throw new IOException("Relay: не подтверждено закрытие проверочной сессии");
    }
    boolean udpEnabled(){return dnstt==null&&settings.udp;}
    private boolean v2(){return settings.local()||settings.udp||settings.dynamicVpn;}
    private String localPassword(){
        StringBuilder b=new StringBuilder(64);
        for(byte value:localToken)b.append(String.format(Locale.ROOT,"%02x",value&255));
        return b.toString();
    }
    Profile vpnEntry(){
        if(service==null)throw new IllegalStateException("Not a VPN ingress");
        return Profile.parse("socks://igla:"+localPassword()+"@127.0.0.1:"+listener.getLocalPort()+"#igLA-relay");
    }
    private SocketFactory protectedSockets(){
        return new SocketFactory(){
            @Override public Socket createSocket()throws IOException{
                guard();Socket s=new Socket(Proxy.NO_PROXY);
                try{
                    if(!service.protect(s))throw new IOException("Relay: protect failed");
                    network.bindSocket(s);return s;
                }catch(IOException|RuntimeException e){try{s.close();}catch(IOException ignored){}throw e;}
            }
            @Override public Socket createSocket(String h,int p)throws IOException{throw new IOException("Relay: route required");}
            @Override public Socket createSocket(String h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Relay: route required");}
            @Override public Socket createSocket(InetAddress h,int p)throws IOException{throw new IOException("Relay: route required");}
            @Override public Socket createSocket(InetAddress h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Relay: route required");}
        };
    }
    private SocketFactory sockets(){
        return new SocketFactory(){
            @Override public Socket createSocket(){
                return new Socket(Proxy.NO_PROXY){
                    @Override public void connect(SocketAddress address)throws IOException{connect(address,15000);}
                    @Override public void connect(SocketAddress address,int timeout)throws IOException{
                        try{
                            guard();
                            if(!(address instanceof InetSocketAddress))throw new IOException("Relay: invalid route");
                            InetSocketAddress dest=(InetSocketAddress)address;
                            if(dest.getPort()!=443||!ROUTE_ADDRESS.equals(dest.getAddress()))throw new IOException("Relay: invalid route");
                            super.connect(new InetSocketAddress(InetAddress.getByAddress(LOCAL_ADDRESS),listener.getLocalPort()),timeout);
                            getOutputStream().write(localToken);getOutputStream().flush();
                            int old=getSoTimeout();setSoTimeout(dnstt==null?15000:60000);
                            try{if(getInputStream().read()!=1)throw new IOException("Relay: соединение не установлено");}
                            finally{setSoTimeout(old);}
                        }catch(IOException|RuntimeException e){try{close();}catch(IOException ignored){}throw e;}
                    }
                };
            }
            @Override public Socket createSocket(String h,int p)throws IOException{throw new IOException("Relay: route required");}
            @Override public Socket createSocket(String h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Relay: route required");}
            @Override public Socket createSocket(InetAddress h,int p)throws IOException{throw new IOException("Relay: route required");}
            @Override public Socket createSocket(InetAddress h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Relay: route required");}
        };
    }
    private void accept(){
        while(!closed){
            try{
                Socket s=listener.accept();
                synchronized(clients){
                    if(closed||clients.size()>=(service==null?4:12)){s.close();continue;}
                    clients.add(s);
                    try{workers.execute(()->pump(s));}
                    catch(RejectedExecutionException stopping){clients.remove(s);s.close();}
                }
            }catch(IOException e){return;}
        }
    }
    private byte[] sign(byte direction,byte[] raw)throws IOException{
        try{
            Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(key,"HmacSHA256"));
            mac.update(direction);byte[] full=mac.doFinal(raw);
            byte[] packet=Arrays.copyOf(raw,raw.length+TAG);System.arraycopy(full,0,packet,raw.length,TAG);return packet;
        }catch(java.security.GeneralSecurityException e){throw new IOException("Relay authentication",e);}
    }
    private javax.crypto.Cipher aead(byte direction,int mode,byte[] nonce,byte[] header)throws IOException{
        try{
            Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(key,"HmacSHA256"));
            mac.update("igla-relay-v2".getBytes(StandardCharsets.US_ASCII));mac.update(direction);
            javax.crypto.Cipher cipher=javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode,new SecretKeySpec(mac.doFinal(),"AES"),new javax.crypto.spec.GCMParameterSpec(128,nonce));
            cipher.updateAAD(header);return cipher;
        }catch(java.security.GeneralSecurityException e){throw new IOException("Relay encryption",e);}
    }
    private int upSize(){return dns?DNS_UP-(v2()?NONCE:0):icmp?ICMP_CHUNK:masque?MASQUE_CHUNK:API_CHUNK;}
    private byte[] frame(int op,byte[] id,int seq,byte[] data,int size)throws IOException{
        ByteBuffer b=ByteBuffer.allocate(HEADER);
        b.put((byte)(v2()?2:1)).put((byte)op).put(id).putInt(seq);
        if(!v2()){
            byte[] raw=Arrays.copyOf(b.array(),HEADER+size);System.arraycopy(data,0,raw,HEADER,size);return sign((byte)'Q',raw);
        }
        byte[] nonce=new byte[NONCE];RANDOM.nextBytes(nonce);
        try{
            byte[] sealed=aead((byte)'Q',javax.crypto.Cipher.ENCRYPT_MODE,nonce,b.array()).doFinal(data,0,size);
            return ByteBuffer.allocate(HEADER+NONCE+sealed.length).put(b.array()).put(nonce).put(sealed).array();
        }catch(java.security.GeneralSecurityException e){throw new IOException("Relay encryption",e);}
    }
    private byte[] exchange(int op,byte[] id,int seq,byte[] data,int size)throws IOException{
        guard();byte[] request=frame(op,id,seq,data,size),reply=null;
        if(turn)return turnExchange(request,id,seq);
        IOException failure=null;
        // A retry keeps the same session and sequence; the server caches the exact reply.
        for(int i=0;i<(dns?3:2);i++){
            guard();
            try{
                reply=dns?query(request):icmp?echo(request):masque?masqueExchange(request):post(request);
                break;
            }
            catch(IOException e){failure=e;}
        }
        if(reply==null)throw failure==null?new IOException("Relay: no reply"):failure;
        return checkedReply(reply,id,seq);
    }
    private byte[] checkedReply(byte[] reply,byte[] id,int seq)throws IOException{
        guard();
        if(reply==null)throw new IOException("Relay: no reply");
        int overhead=HEADER+TAG+(v2()?NONCE:0);
        if(reply.length<overhead||reply.length>HEADER+TAG+(dns?DNS_DOWN:(icmp?ICMP_CHUNK:API_CHUNK)+(v2()?NONCE:0))||
             reply[0]!=(v2()?2:1)||!Arrays.equals(id,Arrays.copyOfRange(reply,2,18))||ByteBuffer.wrap(reply,18,4).getInt()!=seq)
            throw new IOException("Relay: неподтверждённый ответ");
        if(v2()){
            try{
                byte[] hdr=Arrays.copyOf(reply,HEADER),nonce=Arrays.copyOfRange(reply,HEADER,HEADER+NONCE);
                byte[] plain=aead((byte)'R',javax.crypto.Cipher.DECRYPT_MODE,nonce,hdr).doFinal(reply,HEADER+NONCE,reply.length-HEADER-NONCE);
                byte[] decoded=Arrays.copyOf(hdr,HEADER+plain.length+TAG);
                System.arraycopy(plain,0,decoded,HEADER,plain.length);return decoded;
            }catch(java.security.GeneralSecurityException e){throw new IOException("Relay: неподтверждённый ответ",e);}
        }
        if(!MessageDigest.isEqual(reply,sign((byte)'R',Arrays.copyOf(reply,reply.length-TAG))))throw new IOException("Relay: неподтверждённый ответ");
        return reply;
    }
    private javax.crypto.Cipher icmpCipher(byte direction,int mode,byte[] nonce,byte[] magic)throws IOException{
        return carrierCipher("igla-icmp-v1",direction,mode,nonce,magic);
    }
    private javax.crypto.Cipher carrierCipher(String label,byte direction,int mode,byte[] nonce,byte[] magic)throws IOException{
        try{
            Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(key,"HmacSHA256"));
            mac.update(label.getBytes(StandardCharsets.US_ASCII));mac.update(direction);
            javax.crypto.Cipher c=javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            c.init(mode,new SecretKeySpec(mac.doFinal(),"AES"),new javax.crypto.spec.GCMParameterSpec(128,nonce));c.updateAAD(magic);return c;
        }catch(java.security.GeneralSecurityException e){throw new IOException("ICMP relay: encryption",e);}
    }
    private Object nativeNetwork(Class<?> binding){
        return java.lang.reflect.Proxy.newProxyInstance(binding.getClassLoader(),new Class<?>[]{binding},(proxy,method,args)->{
                switch(method.getName()){
                    case "bind":
                        try{
                            guard();int fd=((Number)args[0]).intValue();
                            if(service!=null&&!service.protect(fd))return false;
                            try(android.os.ParcelFileDescriptor dup=android.os.ParcelFileDescriptor.fromFd(fd)){network.bindSocket(dup.getFileDescriptor());}
                            return true;
                        }catch(IOException|RuntimeException failure){return false;}
                    case "cancelled":try{guard();return false;}catch(IOException|RuntimeException stopped){return true;}
                    case "hashCode":return System.identityHashCode(proxy);
                    case "equals":return proxy==args[0];
                    case "toString":return "RelayNetwork";
                    default:throw new UnsupportedOperationException(method.getName());
                }
            });
    }
    private volatile Object masqueSession;
    private volatile TurnAsync turnAsync;
    private final Object turnAsyncLock=new Object();
    // Four independently allocated TURN lanes keep unrelated TCP streams from
    // blocking on the native session's single exchange mutex. A stream stays
    // on its lane; its authenticated sequence/replay protocol is unchanged.
    private static final class TurnLane { volatile Object session; }
    private final TurnLane[] turnLanes={new TurnLane(),new TurnLane(),new TurnLane(),new TurnLane()};
    private Object createDatagramSession()throws IOException{
        guard();
        try{
            Class<?> api=Class.forName("io.nekohasekai.libv2ray.Libv2ray");
            Class<?> binding=Class.forName("io.nekohasekai.libv2ray.SubscriptionNetwork");
            Object session;
            if(turn){
                TurnRelayEndpoint t=TurnRelayEndpoint.parse(settings.endpoint);
                session=api.getMethod("openTurnRelay",String.class,String.class,String.class,String.class,binding)
                    .invoke(null,t.server,t.peer,t.username,t.password,nativeNetwork(binding));
            }else{
                URL endpoint=Subscription.validateUrl(settings.endpoint);
                List<InetAddress> addresses=Subscription.checkedAddresses(endpoint.getHost(),name->Arrays.asList(network.getAllByName(name)));
                if(rtc){
                    InetAddress ip=null,local=null;
                    for(InetAddress a:addresses)if(a instanceof Inet4Address){ip=a;break;}
                    ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
                    LinkProperties lp=cm.getLinkProperties(network);
                    if(lp!=null)for(android.net.LinkAddress a:lp.getLinkAddresses())if(a.getAddress() instanceof Inet4Address&&!a.getAddress().isLoopbackAddress()){local=a.getAddress();break;}
                    if(ip==null||local==null)throw new IOException("WebRTC: требуется обычная сеть IPv4");
                    session=api.getMethod("openWebRtcRelay",String.class,String.class,String.class,String.class,binding)
                        .invoke(null,settings.endpoint,ip.getHostAddress(),local.getHostAddress(),settings.keyHex,nativeNetwork(binding));
                }else{
                    InetAddress ip=addresses.get(0);
                    session=api.getMethod("openMasqueRelay",String.class,String.class,String.class,binding)
                        .invoke(null,settings.endpoint,ip.getHostAddress(),settings.keyHex,nativeNetwork(binding));
                }
            }
            if(session==null)throw new IOException("Datagram relay: нет сессии");
            return session;
        }catch(ReflectiveOperationException|LinkageError|RuntimeException failed){throw new IOException("Datagram relay: сервер или AAR недоступен",failed);}
    }
    private synchronized Object openMasque()throws IOException{
        guard();
        if(masqueSession==null){
            Object session=createDatagramSession();
            masqueSession=session;
            try{guard();}catch(IOException stopped){masqueSession=null;closeDatagram(session);throw stopped;}
        }
        return masqueSession;
    }
    private static void closeDatagram(Object session){
        if(session!=null)try{session.getClass().getMethod("close").invoke(session);}catch(ReflectiveOperationException|RuntimeException ignored){}
    }
    private void closeMasque(){
        Object session=masqueSession;masqueSession=null;
        closeDatagram(session);
        TurnAsync async=turnAsync;turnAsync=null;if(async!=null)async.stop();
        // Do not wait on a lane monitor: close must unblock a native receive.
        for(TurnLane lane:turnLanes){
            Object current=lane.session;lane.session=null;closeDatagram(current);
        }
    }
    private byte[] turnExchange(byte[] request,byte[] id,int seq)throws IOException{
        TurnLane lane=turnLanes[id[id.length-1]&3];
        synchronized(lane){
            IOException failure=null;
            for(int attempt=0;attempt<2;attempt++){
                guard();
                Object session=lane.session;
                try{
                    if(session==null){
                        session=createDatagramSession();lane.session=session;guard();
                    }
                    // Validate before releasing the lane, and retry the same
                    // inner frame/sequence. A failed lane is reopened alone.
                    return checkedReply(exchangeDatagram(session,request),id,seq);
                }catch(IOException failed){
                    failure=failed;
                    if(lane.session==session)lane.session=null;
                    closeDatagram(session);
                }
            }
            throw failure==null?new IOException("TURN: no reply"):failure;
        }
    }

    private static final int TURN_WINDOW=16, TURN_INDEX_MAX=0x3fffffff;
    private boolean turnWindowAdvertised(byte[] reply){
        return reply.length==HEADER+TAG+4&&reply[HEADER]=='T'&&reply[HEADER+1]=='W'&&reply[HEADER+2]=='1'&&reply[HEADER+3]=='6';
    }
    private TurnAsync openTurnAsync()throws IOException{
        synchronized(turnAsyncLock){
            guard();
            if(turnAsync!=null&&!turnAsync.stopped)return turnAsync;
            try{
                Class<?> type=Class.forName("io.nekohasekai.libv2ray.TurnRelaySession");
                type.getMethod("send",byte[].class);type.getMethod("receive");
            }catch(ReflectiveOperationException|LinkageError missing){return null;}
            Object nativeSession=createDatagramSession();
            try{
                guard();
                TurnAsync next=new TurnAsync(nativeSession);
                turnAsync=next;
                guard();
                next.start();
                return next;
            }catch(IOException|ReflectiveOperationException|RuntimeException failure){
                closeDatagram(nativeSession);turnAsync=null;
                throw new IOException("TURN: окно недоступно",failure);
            }
        }
    }
    private byte[] turnEnvelope(byte[] request)throws IOException{
        byte[] magic={'T','Q','0','1'},nonce=new byte[NONCE];RANDOM.nextBytes(nonce);
        try{
            byte[] sealed=carrierCipher("igla-turn-v1",(byte)'Q',javax.crypto.Cipher.ENCRYPT_MODE,nonce,magic).doFinal(request);
            return ByteBuffer.allocate(4+NONCE+sealed.length).put(magic).put(nonce).put(sealed).array();
        }catch(java.security.GeneralSecurityException failure){throw new IOException("TURN encryption",failure);}
    }
    private byte[] turnUnwrap(byte[] reply)throws IOException{
        byte[] magic={'T','R','0','1'};
        if(reply==null||reply.length<70||reply.length>1106||!Arrays.equals(magic,Arrays.copyOf(reply,4)))throw new IOException("TURN reply");
        try{return carrierCipher("igla-turn-v1",(byte)'R',javax.crypto.Cipher.DECRYPT_MODE,Arrays.copyOfRange(reply,4,16),magic).doFinal(reply,16,reply.length-16);}
        catch(java.security.GeneralSecurityException failure){throw new IOException("TURN authentication",failure);}
    }
    private final class TurnPending {
        final byte[] id,request;
        final int seq;
        final ByteBuffer token;
        volatile CompletableFuture<byte[]> response=new CompletableFuture<>();
        long lastSent;
        TurnPending(int op,byte[] id,int seq,byte[] data,int len)throws IOException{
            this.id=id;this.seq=seq;request=frame(op,id,seq,data,len);
            token=ByteBuffer.wrap(Arrays.copyOfRange(request,2,HEADER));
        }
    }
    private final class TurnAsync {
        final Object session;
        final java.lang.reflect.Method send,receive;
        final ConcurrentHashMap<ByteBuffer,TurnPending> pending=new ConcurrentHashMap<>();
        volatile boolean stopped;
        TurnAsync(Object session)throws ReflectiveOperationException{
            this.session=session;send=session.getClass().getMethod("send",byte[].class);receive=session.getClass().getMethod("receive");
        }
        void start(){
            Thread thread=new Thread(this::readLoop,"igla-turn-receive");thread.setDaemon(true);thread.start();
        }
        void stop(){
            synchronized(this){if(stopped)return;stopped=true;}
            for(TurnPending p:pending.values())p.response.completeExceptionally(new IOException("TURN: receive stopped"));
            closeDatagram(session);
        }
        void readLoop(){
            try{
                while(!stopped){
                    guard();byte[] packet=(byte[])receive.invoke(session);
                    if(packet==null||packet.length==0)continue;
                    try{
                        byte[] raw=turnUnwrap(packet);
                        if(raw.length<HEADER)continue;
                        TurnPending p=pending.get(ByteBuffer.wrap(Arrays.copyOfRange(raw,2,HEADER)));
                        if(p!=null)p.response.complete(checkedReply(raw,p.id,p.seq));
                    }catch(IOException invalid){/* Ignore unauthenticated or stale replies. */}
                }
            }catch(IOException|ReflectiveOperationException|RuntimeException|LinkageError failure){stop();}
        }
        void transmit(TurnPending p)throws IOException{
            guard();if(stopped)throw new IOException("TURN: stopped");
            try{send.invoke(session,turnEnvelope(p.request));p.lastSent=android.os.SystemClock.elapsedRealtime();}
            catch(ReflectiveOperationException|RuntimeException|LinkageError failure){stop();throw new IOException("TURN: send failed",failure);}
        }
        TurnPending submit(int op,byte[] id,int seq,byte[] data,int len)throws IOException{
            TurnPending p=new TurnPending(op,id,seq,data,len);
            if(pending.putIfAbsent(p.token,p)!=null)throw new IOException("TURN: duplicate sequence");
            try{transmit(p);return p;}catch(IOException failed){forget(p);throw failed;}
        }
        void forget(TurnPending p){pending.remove(p.token,p);}
        void refreshBusy(TurnPending p)throws IOException{
            CompletableFuture<byte[]> future=p.response;
            if(future.isDone()&&!future.isCompletedExceptionally()&&!future.isCancelled()&&android.os.SystemClock.elapsedRealtime()-p.lastSent>=20){
                byte[] reply=future.getNow(null);
                if(reply!=null&&(reply[1]&255)==4){p.response=new CompletableFuture<>();transmit(p);}
            }
        }
        byte[] await(TurnPending p,Socket socket,boolean download)throws IOException,InterruptedException{
            int losses=0,busy=0;
            while(!stopped&&!socket.isClosed()){
                guard();
                try{
                    byte[] reply=p.response.get(700,TimeUnit.MILLISECONDS);
                    if((reply[1]&255)!=4)return reply;
                    // No downstream data yet is not a packet loss. Poll only
                    // the oldest missing index, with bounded idle backoff.
                    if(!download&&++busy>=20)throw new IOException("TURN: upload window stalled");
                    if(download)busy=Math.min(busy+1,5);
                    Thread.sleep(download?Math.min(100,10L*busy):10);
                    p.response=new CompletableFuture<>();losses=0;transmit(p);
                }catch(TimeoutException missing){
                    if(++losses>=20)throw new IOException("TURN: missing packet "+Integer.toUnsignedString(p.seq));
                    transmit(p);
                }catch(ExecutionException failed){throw new IOException("TURN: receive failed",failed.getCause());}
            }
            throw new IOException("TURN: stream closed");
        }
    }
    private void uploadTurnWindow(TurnAsync async,Socket s,InputStream in,byte[] id)throws IOException,InterruptedException{
        ArrayDeque<TurnPending> pending=new ArrayDeque<>();
        byte[] buffer=new byte[MASQUE_CHUNK];int next=1;boolean eof=false;
        try{
            // Backpressure: at most sixteen immutable blocks per direction.
            while(!eof||!pending.isEmpty()){
                guard();
                while(!eof&&pending.size()<TURN_WINDOW){
                    if(!pending.isEmpty()&&in.available()==0)break;
                    int n=in.read(buffer);eof=n<0;
                    if(next>TURN_INDEX_MAX)throw new IOException("TURN: sequence exhausted");
                    pending.addLast(async.submit(13,id,0x40000000|next++,buffer,Math.max(n,0)));
                }
                if(!pending.isEmpty()){
                    TurnPending p=pending.peekFirst();
                    if(async.await(p,s,false)[1]!=0)throw new IOException("TURN: upstream write failed");
                    async.forget(p);pending.removeFirst();
                }
            }
        }finally{for(TurnPending p:pending)async.forget(p);}
    }
    private void runTurnWindow(TurnAsync async,Socket s,InputStream in,OutputStream out,byte[] id)throws IOException,InterruptedException{
        s.setSoTimeout(0);
        java.util.concurrent.atomic.AtomicReference<Exception> uploadFailure=new java.util.concurrent.atomic.AtomicReference<>();
        Thread upload=new Thread(()->{
            try{uploadTurnWindow(async,s,in,id);}
            catch(IOException|InterruptedException|RuntimeException failure){uploadFailure.set(failure);try{s.close();}catch(IOException ignored){}}
        },"igla-turn-upload");upload.setDaemon(true);upload.start();
        ArrayDeque<TurnPending> pending=new ArrayDeque<>();
        int next=1,ack=0;
        try{
            while(!s.isClosed()){
                while(pending.size()<TURN_WINDOW){
                    if(next>TURN_INDEX_MAX)throw new IOException("TURN: sequence exhausted");
                    byte[] data=ByteBuffer.allocate(4).putInt(ack).array();
                    pending.addLast(async.submit(14,id,0x80000000|next++,data,data.length));
                }
                TurnPending p=pending.peekFirst();
                byte[] reply=async.await(p,s,true);
                int status=reply[1]&255;
                if(status>1)throw new IOException("TURN: upstream read failed");
                int count=reply.length-HEADER-TAG;
                if(count>MASQUE_CHUNK)throw new IOException("TURN: oversized block");
                if(count>0){out.write(reply,HEADER,count);out.flush();}
                ack=p.seq&TURN_INDEX_MAX;
                async.forget(p);pending.removeFirst();
                if(status==0)for(TurnPending waiting:pending)async.refreshBusy(waiting);
                if(status==1){
                    s.shutdownOutput();
                    while(upload.isAlive()){guard();upload.join(250);}
                    break;
                }
            }
            if(uploadFailure.get()!=null)throw new IOException("TURN: upload failed",uploadFailure.get());
        }finally{
            for(TurnPending p:pending)async.forget(p);
            try{s.close();}catch(IOException ignored){}
            upload.interrupt();
        }
    }

    private byte[] masqueExchange(byte[] data)throws IOException{
        Object session=openMasque();
        try{return exchangeDatagram(session,data);}
        catch(IOException failed){
            synchronized(this){if(masqueSession==session){masqueSession=null;closeDatagram(session);}}
            throw failed;
        }
    }
    private byte[] exchangeDatagram(Object session,byte[] data)throws IOException{
        try{
            byte[] request=data;
            byte[] responseMagic={'T','R','0','1'};
            if(turn){
                byte[] magic={'T','Q','0','1'},nonce=new byte[NONCE];RANDOM.nextBytes(nonce);
                byte[] sealed=carrierCipher("igla-turn-v1",(byte)'Q',javax.crypto.Cipher.ENCRYPT_MODE,nonce,magic).doFinal(data);
                request=ByteBuffer.allocate(4+NONCE+sealed.length).put(magic).put(nonce).put(sealed).array();
            }
            byte[] reply=(byte[])session.getClass().getMethod("exchange",byte[].class).invoke(session,request);
            guard();
            if(!turn)return reply;
            if(reply==null||reply.length<70||reply.length>1106||!Arrays.equals(responseMagic,Arrays.copyOf(reply,4)))
                throw new IOException("TURN: ответ не подтверждён");
            return carrierCipher("igla-turn-v1",(byte)'R',javax.crypto.Cipher.DECRYPT_MODE,Arrays.copyOfRange(reply,4,16),responseMagic).doFinal(reply,16,reply.length-16);
        }catch(ReflectiveOperationException|java.security.GeneralSecurityException|LinkageError|RuntimeException failed){
            throw new IOException("Datagram relay: обмен не подтверждён",failed);
        }
    }
    private byte[] echo(byte[] data)throws IOException{
        guard();
        byte[] magic={'I','Q','0','1'},responseMagic={'I','R','0','1'},nonce=new byte[NONCE];RANDOM.nextBytes(nonce);
        try{
            byte[] sealed=icmpCipher((byte)'Q',javax.crypto.Cipher.ENCRYPT_MODE,nonce,magic).doFinal(data);
            byte[] packet=ByteBuffer.allocate(4+NONCE+sealed.length).put(magic).put(nonce).put(sealed).array();
            Class<?> api=Class.forName("io.nekohasekai.libv2ray.Libv2ray");
            Class<?> binding=Class.forName("io.nekohasekai.libv2ray.SubscriptionNetwork");
            Object cb=nativeNetwork(binding);
            byte[] reply=(byte[])api.getMethod("exchangeIcmpRelay",String.class,byte[].class,binding).invoke(null,settings.endpoint,packet,cb);
            guard();
            if(reply==null||reply.length<32||reply.length>1432||!Arrays.equals(responseMagic,Arrays.copyOf(reply,4)))throw new IOException("ICMP relay: ответ не подтверждён");
            return icmpCipher((byte)'R',javax.crypto.Cipher.DECRYPT_MODE,Arrays.copyOfRange(reply,4,16),responseMagic).doFinal(reply,16,reply.length-16);
        }catch(ClassNotFoundException|NoSuchMethodException|LinkageError missing){throw new IOException("ICMP relay: требуется обновление AAR");}
        catch(java.lang.reflect.InvocationTargetException failed){throw new IOException("ICMP relay: ping-сокет или сервер недоступен",failed);}
        catch(ReflectiveOperationException|java.security.GeneralSecurityException|RuntimeException failed){throw new IOException("ICMP relay: неподтверждённый обмен",failed);}
    }
    private byte[] cloudExchange(byte[] data)throws IOException{
        guard();
        byte[] randomId=new byte[16],nonce=new byte[NONCE];RANDOM.nextBytes(randomId);RANDOM.nextBytes(nonce);
        String id=CloudRelay.hex(randomId);
        byte[] magic={'C','Q','0','1'},responseMagic={'C','R','0','1'};
        byte[] aad=ByteBuffer.allocate(36).put(magic).put(id.getBytes(StandardCharsets.US_ASCII)).array();
        try{
            byte[] sealed=carrierCipher("igla-cloud-v1",(byte)'Q',javax.crypto.Cipher.ENCRYPT_MODE,nonce,aad).doFinal(data);
            byte[] packet=ByteBuffer.allocate(4+NONCE+sealed.length).put(magic).put(nonce).put(sealed).array();
            byte[] reply=cloud.exchange(api,id,packet,this::guard);
            guard();
            if(reply==null||reply.length<70||reply.length>CloudRelay.MAX_FRAME||!Arrays.equals(responseMagic,Arrays.copyOf(reply,4)))
                throw new IOException("S3: ответ не подтверждён");
            byte[] responseAad=ByteBuffer.allocate(36).put(responseMagic).put(id.getBytes(StandardCharsets.US_ASCII)).array();
            byte[] result=carrierCipher("igla-cloud-v1",(byte)'R',javax.crypto.Cipher.DECRYPT_MODE,Arrays.copyOfRange(reply,4,16),responseAad).doFinal(reply,16,reply.length-16);
            cloud.cleanup(api,id);
            return result;
        }catch(java.security.GeneralSecurityException e){throw new IOException("S3: ответ не подтверждён",e);}
    }
    private byte[] post(byte[] data)throws IOException{
        if(cloud!=null)return cloudExchange(data);
        okhttp3.Request req=new okhttp3.Request.Builder().url(settings.endpoint)
            .header("Cache-Control","no-store").post(okhttp3.RequestBody.create(okhttp3.MediaType.parse("application/octet-stream"),data)).build();
        try(okhttp3.Response r=api.newCall(req).execute()){
            if(r.code()!=200||r.body()==null)throw new IOException("Relay API: HTTP "+r.code());
            try(InputStream in=r.body().byteStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buf=new byte[4096];int n;
                while((n=in.read(buf))!=-1){if(out.size()+n>HEADER+TAG+API_CHUNK+(v2()?NONCE:0))throw new IOException("Relay API: oversized reply");out.write(buf,0,n);}
                return out.toByteArray();
            }
        }
    }
    private static String base32(byte[] data){
        String alphabet="abcdefghijklmnopqrstuvwxyz234567";StringBuilder b=new StringBuilder();int bits=0,v=0;
        for(byte x:data){v=(v<<8)|(x&255);bits+=8;while(bits>=5){bits-=5;b.append(alphabet.charAt((v>>bits)&31));}}
        if(bits>0)b.append(alphabet.charAt((v<<(5-bits))&31));return b.toString();
    }
    private byte[] dnsPacket(byte[] message,int tx)throws IOException{
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();DataOutputStream out=new DataOutputStream(bytes);
        out.writeShort(tx);out.writeShort(0x0100);out.writeShort(1);out.writeShort(0);out.writeShort(0);out.writeShort(0);
        String enc=base32(message);
        for(int i=0;i<enc.length();i+=50){byte[] part=enc.substring(i,Math.min(i+50,enc.length())).getBytes(StandardCharsets.US_ASCII);out.writeByte(part.length);out.write(part);}
        for(String label:settings.endpoint.split("\\.")){byte[] part=label.getBytes(StandardCharsets.US_ASCII);out.writeByte(part.length);out.write(part);}
        out.writeByte(0);out.writeShort(16);out.writeShort(1);out.flush();
        if(bytes.size()>271)throw new IOException("Relay DNS: query too large");return bytes.toByteArray();
    }
    private static void skipName(ByteBuffer b)throws IOException{
        int labels=0;while(b.hasRemaining()&&labels++<128){
            int n=b.get()&255;if(n==0)return;
            if((n&0xc0)==0xc0){if(!b.hasRemaining())throw new IOException("DNS name");b.get();return;}
            if(n>63||b.remaining()<n)throw new IOException("DNS name");
            b.position(b.position()+n);
        }
        throw new IOException("DNS name");
    }
    private static byte[] parseDns(byte[] raw,int length,int id)throws IOException{
        try{
            ByteBuffer b=ByteBuffer.wrap(raw,0,length);
            if(b.remaining()<12||(b.getShort()&65535)!=id)throw new IOException("DNS ID");
            int flags=b.getShort()&65535,questions=b.getShort()&65535,answers=b.getShort()&65535;b.getInt();
            if((flags&0x8000)==0||(flags&0x020f)!=0||questions!=1||answers>32)throw new IOException("DNS response");
            skipName(b);if((b.getShort()&65535)!=16||(b.getShort()&65535)!=1)throw new IOException("DNS question");
            for(int i=0;i<answers;i++){
                skipName(b);int type=b.getShort()&65535,cls=b.getShort()&65535;b.getInt();int len=b.getShort()&65535;
                if(len>b.remaining())throw new IOException("DNS length");int end=b.position()+len;
                if(type==16&&cls==1){
                    ByteArrayOutputStream txt=new ByteArrayOutputStream();
                    while(b.position()<end){int n=b.get()&255;if(n>end-b.position())throw new IOException("DNS TXT");byte[] p=new byte[n];b.get(p);txt.write(p);}
                    return Base64.getUrlDecoder().decode(txt.toByteArray());
                }
                b.position(end);
            }
            throw new IOException("DNS TXT missing");
        }catch(java.nio.BufferUnderflowException|IllegalArgumentException invalid){throw new IOException("DNS response",invalid);}
    }
    private byte[] query(byte[] message)throws IOException{
        int id=RANDOM.nextInt(65536);byte[] packet=dnsPacket(message,id);
        try(DatagramSocket udp=new DatagramSocket()){
            datagrams.add(udp);
            try{
                guard();if(service!=null&&!service.protect(udp))throw new IOException("Relay: protect failed");
                network.bindSocket(udp);udp.connect(new InetSocketAddress(resolver,53));udp.setSoTimeout(2500);
                udp.send(new DatagramPacket(packet,packet.length));
                byte[] buffer=new byte[4096];DatagramPacket reply=new DatagramPacket(buffer,buffer.length);udp.receive(reply);
                return parseDns(buffer,reply.getLength(),id);
            }finally{datagrams.remove(udp);}
        }
    }
    private static final class SocksRequest {
        final int command,port;final String target;
        SocksRequest(int command,int port,String target){this.command=command;this.port=port;this.target=target;}
    }
    private SocksRequest socks(DataInputStream in,OutputStream out)throws IOException{
        if(in.readUnsignedByte()!=5)return null;
        int methods=in.readUnsignedByte();boolean auth=false;
        for(int i=0;i<methods;i++)if(in.readUnsignedByte()==2)auth=true;
        out.write(new byte[]{5,(byte)(auth?2:255)});out.flush();if(!auth)return null;
        if(in.readUnsignedByte()!=1)return null;
        byte[] user=new byte[in.readUnsignedByte()];in.readFully(user);
        byte[] password=new byte[in.readUnsignedByte()];in.readFully(password);
        boolean accepted=MessageDigest.isEqual(user,"igla".getBytes(StandardCharsets.US_ASCII))&&
            MessageDigest.isEqual(password,localPassword().getBytes(StandardCharsets.US_ASCII));
        out.write(new byte[]{1,(byte)(accepted?0:1)});out.flush();if(!accepted)return null;
        if(in.readUnsignedByte()!=5)return null;
        int command=in.readUnsignedByte();
        if(in.readUnsignedByte()!=0)return null;
        if(!settings.local()&&settings.udp){socksReply(out,7);return null;}
        if(command!=1&&(command!=3||!udpEnabled())){socksReply(out,7);return null;}
        int kind=in.readUnsignedByte();String host;
        if(kind==3){byte[] name=new byte[in.readUnsignedByte()];in.readFully(name);host=new String(name,StandardCharsets.US_ASCII);}
        else if(kind==1||kind==4){byte[] ip=new byte[kind==1?4:16];in.readFully(ip);host=InetAddress.getByAddress(ip).getHostAddress();}
        else return null;
        int port=in.readUnsignedShort();
        if(command==3)return new SocksRequest(command,port,null);
        if(port==0||(!settings.local()&&(!settings.origin.equals(RelaySettings.normalizeHost(host))||port!=settings.port))){
            socksReply(out,2);return null;
        }
        String normalized=RelaySettings.normalizeHost(host);
        if(normalized.isEmpty()||normalized.length()>253){socksReply(out,2);return null;}
        return new SocksRequest(command,port,(normalized.indexOf(':')>=0?"["+normalized+"]":normalized)+":"+port);
    }
    private static void socksReply(OutputStream out,int status)throws IOException{
        out.write(new byte[]{5,(byte)status,0,1,0,0,0,0,0,0});out.flush();
    }
    // A UDP association holds the authenticated TCP control connection open.
    // Each destination has its own encrypted server-side connected UDP socket.
    private static final int MAX_UDP_FLOWS=8, DNS_UDP_MAX=1500;
    private static final byte[] EMPTY=new byte[0];
    private static final class UdpPacket {
        final String target;final byte[] header,data;
        UdpPacket(String target,byte[] header,byte[] data){this.target=target;this.header=header;this.data=data;}
    }
    private static UdpPacket parseUdp(DatagramPacket packet)throws IOException{
        byte[] raw=Arrays.copyOfRange(packet.getData(),packet.getOffset(),packet.getOffset()+packet.getLength());
        DataInputStream in=new DataInputStream(new ByteArrayInputStream(raw));
        if(in.readUnsignedShort()!=0||in.readUnsignedByte()!=0)throw new IOException("SOCKS UDP fragmentation unsupported");
        int kind=in.readUnsignedByte();String host;
        if(kind==3){
            byte[] name=new byte[in.readUnsignedByte()];in.readFully(name);
            host=new String(name,StandardCharsets.US_ASCII);
            if(!host.matches("[A-Za-z0-9.-]+"))throw new IOException("Invalid UDP host");
        }else if(kind==1||kind==4){
            byte[] address=new byte[kind==1?4:16];in.readFully(address);
            host=InetAddress.getByAddress(address).getHostAddress();
        }else throw new IOException("Invalid UDP address");
        int port=in.readUnsignedShort(),offset=raw.length-in.available();
        if(port==0||host.isEmpty()||host.length()>253||raw.length-offset>API_CHUNK)throw new IOException("Invalid UDP datagram");
        return new UdpPacket((host.indexOf(':')>=0?"["+host+"]":host)+":"+port,Arrays.copyOf(raw,offset),Arrays.copyOfRange(raw,offset,raw.length));
    }
    private final class UdpFlow {
        final byte[] id=new byte[16],header;
        int seq;boolean opened;
        long last=android.os.SystemClock.elapsedRealtime();
        UdpFlow(UdpPacket packet)throws IOException{
            header=packet.header;
            RANDOM.nextBytes(id);ByteBuffer.wrap(id).putLong(System.currentTimeMillis()/1000);
            if(exchange(1,id,0,EMPTY,0)[1]!=0)throw new IOException("UDP session unavailable");
            opened=true;
            try{
                byte[] dest=packet.target.getBytes(StandardCharsets.US_ASCII);
                for(int off=0;off<dest.length;){
                    int count=Math.min(upSize(),dest.length-off);
                    byte[] chunk=Arrays.copyOfRange(dest,off,off+count);off+=count;
                    if(exchange(4,id,++seq,chunk,count)[1]!=0)throw new IOException("UDP destination rejected");
                }
                if(exchange(6,id,++seq,EMPTY,0)[1]!=0)throw new IOException("UDP destination unavailable");
            }catch(IOException e){finish();throw e;}
        }
        boolean exchangeUdp(DatagramSocket udp,SocketAddress peer,byte[] data)throws IOException{
            if(dns)return exchangeDnsUdp(udp,peer,data);
            byte[] reply=exchange(data==null?8:7,id,++seq,data==null?EMPTY:data,data==null?0:data.length);
            int status=reply[1]&255;
            if(status!=0&&status!=3)throw new IOException("UDP relay failed");
            if(status==3){
                int count=reply.length-HEADER-TAG;
                byte[] out=Arrays.copyOf(header,header.length+count);
                System.arraycopy(reply,HEADER,out,header.length,count);
                udp.send(new DatagramPacket(out,out.length,peer));
                last=android.os.SystemClock.elapsedRealtime();
            }
            if(data!=null)last=android.os.SystemClock.elapsedRealtime();
            return status==3;
        }
        private boolean exchangeDnsUdp(DatagramSocket udp,SocketAddress peer,byte[] data)throws IOException{
            if(data!=null){
                if(data.length>DNS_UDP_MAX)return false;
                for(int off=0;off<data.length;){
                    int count=Math.min(upSize(),data.length-off);
                    byte[] chunk=Arrays.copyOfRange(data,off,off+count);off+=count;
                    if(exchange(10,id,++seq,chunk,count)[1]!=0)throw new IOException("DNS UDP upload failed");
                }
                if(exchange(11,id,++seq,EMPTY,0)[1]!=0)throw new IOException("DNS UDP send failed");
                last=android.os.SystemClock.elapsedRealtime();
            }
            ByteArrayOutputStream packet=new ByteArrayOutputStream();
            for(int chunks=0;chunks<32;chunks++){
                byte[] reply=exchange(12,id,++seq,EMPTY,0);
                int status=reply[1]&255,count=reply.length-HEADER-TAG;
                if(status==0&&packet.size()==0&&count==0)return false;
                if((status!=3&&status!=4)||packet.size()+count>DNS_UDP_MAX||(status==4&&count==0))
                    throw new IOException("DNS UDP reply rejected");
                packet.write(reply,HEADER,count);
                if(status==3){
                    byte[] out=Arrays.copyOf(header,header.length+packet.size());
                    System.arraycopy(packet.toByteArray(),0,out,header.length,packet.size());
                    udp.send(new DatagramPacket(out,out.length,peer));
                    last=android.os.SystemClock.elapsedRealtime();return true;
                }
            }
            throw new IOException("DNS UDP fragment limit");
        }
        void finish(){if(opened&&!closed)try{exchange(3,id,++seq,EMPTY,0);}catch(IOException ignored){}opened=false;}
    }
    private void udpAssociate(Socket control,DataInputStream in,OutputStream out,int requestedPort)throws IOException{
        if(!udpEnabled())throw new IOException("UDP disabled");
        Map<String,UdpFlow> flows=new LinkedHashMap<>();
        InetAddress loopback=InetAddress.getByAddress(LOCAL_ADDRESS);
        SocketAddress peer=requestedPort==0?null:new InetSocketAddress(loopback,requestedPort);
        try(DatagramSocket udp=new DatagramSocket(new InetSocketAddress(loopback,0))){
            datagrams.add(udp);
            try{
                if(peer!=null)udp.connect(peer);
                int port=udp.getLocalPort();
                out.write(new byte[]{5,0,0,1,127,0,0,1,(byte)(port>>8),(byte)port});out.flush();
                control.setSoTimeout(1);udp.setSoTimeout(20);
                byte[] buffer=new byte[65535];int round=0;
                while(!closed){
                    guard();
                    // EOF or unexpected control data terminates the association.
                    try{in.read();break;}catch(SocketTimeoutException alive){}
                    DatagramPacket packet=new DatagramPacket(buffer,buffer.length);
                    UdpFlow sent=null;
                    try{
                        udp.receive(packet);
                        if(!packet.getAddress().equals(loopback)||(peer!=null&&!peer.equals(packet.getSocketAddress())))continue;
                        UdpPacket parsed;
                        try{parsed=parseUdp(packet);}catch(IOException malformed){continue;}
                        if((dns&&parsed.data.length>DNS_UDP_MAX)||(icmp&&parsed.data.length>ICMP_CHUNK)||(masque&&parsed.data.length>MASQUE_CHUNK))continue;
                        if(peer==null){peer=packet.getSocketAddress();udp.connect(peer);}
                        UdpFlow flow=flows.get(parsed.target);
                        if(flow==null&&flows.size()<MAX_UDP_FLOWS){
                            try{flow=new UdpFlow(parsed);flows.put(parsed.target,flow);}catch(IOException unavailable){continue;}
                        }
                        if(flow!=null){
                            try{flow.exchangeUdp(udp,peer,parsed.data);sent=flow;}
                            catch(IOException failed){flows.remove(parsed.target);flow.finish();}
                        }
                    }catch(SocketTimeoutException waiting){}
                    long now=android.os.SystemClock.elapsedRealtime();
                    Iterator<Map.Entry<String,UdpFlow>> it=flows.entrySet().iterator();
                    while(it.hasNext()){
                        UdpFlow f=it.next().getValue();
                        if(now-f.last>30000){it.remove();f.finish();}
                    }
                    if(!flows.isEmpty()&&peer!=null){
                        List<Map.Entry<String,UdpFlow>> active=new ArrayList<>(flows.entrySet());
                        Map.Entry<String,UdpFlow> entry=active.get(Math.floorMod(round++,active.size()));
                        UdpFlow f=entry.getValue();
                        if(f!=sent)try{f.exchangeUdp(udp,peer,null);}catch(IOException failed){flows.remove(entry.getKey());f.finish();}
                    }
                }
            }finally{datagrams.remove(udp);for(UdpFlow f:flows.values())f.finish();}
        }
    }
    /** Fixed VPN UDP ingress. Only the configured server can be reached;
     * native QUIC still authenticates the original TLS identity. */
    int rawUdpIngress()throws IOException{
        if(service==null||settings.local()||dns||masque||!udpEnabled())throw new IOException("Relay: требуется фиксированный UDP-профиль");
        verifyLocalCarrier();
        String host=settings.origin;
        String target=(host.indexOf(':')>=0?"["+host+"]":host)+":"+settings.port;
        UdpPacket template=new UdpPacket(target,EMPTY,EMPTY);
        UdpFlow probe=new UdpFlow(template);probe.finish();
        DatagramSocket udp=new DatagramSocket(new InetSocketAddress(InetAddress.getByAddress(LOCAL_ADDRESS),0));
        datagrams.add(udp);
        try{
            udp.setSoTimeout(20);
            workers.execute(()->rawUdpLoop(udp,template));
            return udp.getLocalPort();
        }catch(IOException|RuntimeException e){datagrams.remove(udp);udp.close();throw e;}
    }
    private void rawUdpLoop(DatagramSocket udp,UdpPacket template){
        Map<SocketAddress,UdpFlow> flows=new LinkedHashMap<>();
        try(DatagramSocket socket=udp){
            int max=icmp?ICMP_CHUNK:API_CHUNK;
            byte[] buffer=new byte[max+1];int round=0;
            while(!closed){
                guard();
                DatagramPacket packet=new DatagramPacket(buffer,buffer.length);UdpFlow sent=null;
                try{
                    socket.receive(packet);
                    if(!packet.getAddress().isLoopbackAddress()||packet.getLength()>max)continue;
                    SocketAddress peer=packet.getSocketAddress();
                    UdpFlow flow=flows.get(peer);
                    if(flow==null&&flows.size()<4){
                        try{flow=new UdpFlow(template);flows.put(peer,flow);}catch(IOException failed){continue;}
                    }
                    if(flow!=null){
                        try{flow.exchangeUdp(socket,peer,Arrays.copyOf(buffer,packet.getLength()));sent=flow;}
                        catch(IOException failed){flows.remove(peer);flow.finish();}
                    }
                }catch(SocketTimeoutException waiting){}
                long now=android.os.SystemClock.elapsedRealtime();
                Iterator<Map.Entry<SocketAddress,UdpFlow>> it=flows.entrySet().iterator();
                while(it.hasNext()){UdpFlow f=it.next().getValue();if(now-f.last>30000){it.remove();f.finish();}}
                if(!flows.isEmpty()){
                    List<Map.Entry<SocketAddress,UdpFlow>> active=new ArrayList<>(flows.entrySet());
                    Map.Entry<SocketAddress,UdpFlow> e=active.get(Math.floorMod(round++,active.size()));
                    UdpFlow f=e.getValue();
                    if(f!=sent)try{f.exchangeUdp(socket,e.getKey(),null);}catch(IOException failed){flows.remove(e.getKey());f.finish();}
                }
            }
        }catch(IOException stopped){/* fail closed: the native VPN peer has no direct route */}
        finally{datagrams.remove(udp);for(UdpFlow f:flows.values())f.finish();}
    }
    private static final class NativeTurnTcp implements AutoCloseable {
        final Object stream;
        NativeTurnTcp(Object stream){this.stream=stream;}
        Object call(String name,Class<?>[] types,Object... args)throws IOException{
            try{return stream.getClass().getMethod(name,types).invoke(stream,args);}
            catch(ReflectiveOperationException|RuntimeException e){throw new IOException("TURN TCP: "+name,e);}
        }
        byte[] read()throws IOException{return (byte[])call("read",new Class<?>[0]);}
        void write(byte[] b)throws IOException{call("write",new Class<?>[]{byte[].class},b);}
        void closeWrite()throws IOException{call("closeWrite",new Class<?>[0]);}
        public void close(){try{call("close",new Class<?>[0]);}catch(IOException ignored){}}
    }
    private String fixedTurnTarget(){
        return settings.local()?"":(settings.origin.indexOf(':')>=0?"["+settings.origin+"]":settings.origin)+":"+settings.port;
    }
    private NativeTurnTcp openTurnTcp(String target)throws IOException{
        guard();
        String address="";
        if(!target.isEmpty()){
            int split=target.lastIndexOf(':');
            if(split<=0)throw new IOException("TURN TCP: неверный адрес");
            String host=target.substring(0,split);
            if(host.startsWith("[")&&host.endsWith("]"))host=host.substring(1,host.length()-1);
            for(InetAddress ip:network.getAllByName(host)){
                if(ip instanceof Inet4Address&&Subscription.publicAddress(ip)){address=ip.getHostAddress()+target.substring(split);break;}
            }
            if(address.isEmpty())throw new IOException("TURN TCP: требуется публичный IPv4 назначения");
        }
        try{
            Class<?> api=Class.forName("io.nekohasekai.libv2ray.Libv2ray");
            Class<?> binding=Class.forName("io.nekohasekai.libv2ray.SubscriptionNetwork");
            Object nativeStream=api.getMethod("openTurnTcp",String.class,String.class,String.class,String.class,binding)
                .invoke(null,turnEndpoint.server,address,turnEndpoint.username,turnEndpoint.password,nativeNetwork(binding));
            NativeTurnTcp stream=new NativeTurnTcp(nativeStream);
            tcpStreams.add(stream);
            try{guard();return stream;}catch(IOException stopped){tcpStreams.remove(stream);stream.close();throw stopped;}
        }catch(ReflectiveOperationException|RuntimeException failure){throw new IOException("TURN TCP: не удалось открыть RFC 6062",failure);}
    }
    private boolean verifyTurnTcp()throws IOException{
        if(!turn||!turnEndpoint.standard())return false;
        String target=fixedTurnTarget();
        try(NativeTurnTcp stream=openTurnTcp(target)){
            tcpStreams.remove(stream);
            android.util.Log.i("igLA-Relay","TURN RFC 6062 confirmed");
            return true;
        }catch(IOException failed){
            guard();
            if(!turnEndpoint.custom())throw failed;
            android.util.Log.i("igLA-Relay","TURN RFC 6062 unavailable; trying configured UDP tunnel");
            return false;
        }
    }
    private NativeTurnTcp selectTurnTcp(String target)throws IOException{
        if(!turn||!turnEndpoint.standard())return null;
        if(turnEndpoint.custom()&&Boolean.FALSE.equals(turnModes.get(target)))return null;
        try{
            NativeTurnTcp stream=openTurnTcp(target);
            if(turnModes.size()<256)turnModes.put(target,true);
            android.util.Log.i("igLA-Relay","TURN RFC 6062 active");
            return stream;
        }catch(IOException failed){
            guard();
            if(!turnEndpoint.custom())throw failed;
            if(turnModes.size()<256)turnModes.put(target,false);
            android.util.Log.i("igLA-Relay","TURN TCP unavailable; using configured UDP tunnel");
            return null;
        }
    }
    private void pipeTurnTcp(NativeTurnTcp stream,Socket socket,InputStream in,OutputStream out)throws IOException{
        try(NativeTurnTcp upstream=stream){
            socket.setSoTimeout(0);
            Thread upload=new Thread(()->{
                byte[] data=new byte[16384];
                try{int n;while((n=in.read(data))!=-1){guard();upstream.write(Arrays.copyOf(data,n));}upstream.closeWrite();}
                catch(IOException failure){upstream.close();try{socket.close();}catch(IOException ignored){}}
            },"turn-rfc6062-up");
            upload.setDaemon(true);upload.start();
            byte[] data;while((data=upstream.read())!=null&&data.length!=0){guard();out.write(data);out.flush();}
        }finally{tcpStreams.remove(stream);}
    }
    private void pump(Socket socket){
        byte[] id=new byte[16];RANDOM.nextBytes(id);ByteBuffer.wrap(id).putLong(System.currentTimeMillis()/1000);
        int seq=0;boolean opened=false;
        try(Socket s=socket){
            s.setSoTimeout(3000);DataInputStream in=new DataInputStream(s.getInputStream());OutputStream out=s.getOutputStream();
            String target=null;
            if(service==null){byte[] check=new byte[localToken.length];in.readFully(check);if(!MessageDigest.isEqual(check,localToken))return;
                if(settings.dynamicVpn)target=(settings.origin.indexOf(':')>=0?"["+settings.origin+"]":settings.origin)+":"+settings.port;
            }
            else {
                SocksRequest req=socks(in,out);if(req==null)return;
                if(req.command==3){udpAssociate(s,in,out,req.port);return;}
                target=req.target;
            }
            if(dnstt!=null){
                if(target==null)target=(settings.origin.indexOf(':')>=0?"["+settings.origin+"]":settings.origin)+":"+settings.port;
                try(Socket upstream=dnstt.connect(target)){
                    if(service==null){out.write(1);out.flush();}else socksReply(out,0);
                    s.setSoTimeout(0);
                    Thread upload=new Thread(()->{try{copyStream(in,upstream.getOutputStream());upstream.shutdownOutput();}catch(IOException failure){try{upstream.close();}catch(IOException ignored){}}},"dnstt-tcp-up");
                    upload.setDaemon(true);upload.start();
                    try{copyStream(upstream.getInputStream(),out);}finally{try{s.close();}catch(IOException ignored){}}
                }
                return;
            }
            if(turn){
                if(target==null)target=fixedTurnTarget();
                NativeTurnTcp stream=selectTurnTcp(target);
                if(stream!=null){
                    try{if(service==null){out.write(1);out.flush();}else socksReply(out,0);pipeTurnTcp(stream,s,in,out);}
                    finally{tcpStreams.remove(stream);stream.close();}
                    return;
                }
            }
            byte[] buffer=new byte[upSize()];
            byte[] reply=exchange(1,id,0,buffer,0);
            if(reply[1]!=0){if(service!=null)socksReply(out,5);throw new IOException("Relay: upstream unavailable");}
            opened=true;
            if(settings.local()||settings.dynamicVpn){
                byte[] destination=target.getBytes(StandardCharsets.US_ASCII);
                for(int off=0;off<destination.length;){
                    int n=Math.min(buffer.length,destination.length-off);System.arraycopy(destination,off,buffer,0,n);off+=n;
                    reply=exchange(4,id,++seq,buffer,n);
                    if(reply[1]!=0){if(service!=null)socksReply(out,5);throw new IOException("Relay: destination rejected");}
                }
                reply=exchange(5,id,++seq,buffer,0);
                if(reply[1]!=0){if(service!=null)socksReply(out,5);throw new IOException("Relay: upstream unavailable");}
            }
            TurnAsync async=turn&&turnWindowAdvertised(reply)?openTurnAsync():null;
            if(service==null){out.write(1);out.flush();}else socksReply(out,0);
            if(async!=null){
                android.util.Log.i("igLA-Relay","TURN TCP window 16 active");
                runTurnWindow(async,s,in,out,id);
                return;
            }
            s.setSoTimeout(turn?10:40);
            int lastDown=0,idlePolls=0;
            while(!closed){
                guard();int n;
                if(turn)s.setSoTimeout(lastDown>0?1:10);
                try{n=in.read(buffer);}catch(SocketTimeoutException wait){n=0;}
                if(n<0)break;
                reply=exchange(2,id,++seq,buffer,n);
                int status=reply[1]&255;
                if(status>1)throw new IOException("Relay: upstream failed");
                int count=reply.length-HEADER-TAG;
                if(count>0){out.write(reply,HEADER,count);out.flush();}
                if(status==1){opened=false;break;}
                lastDown=count;
                if(n==0&&count==0){
                    if(turn){idlePolls=Math.min(idlePolls+1,4);Thread.sleep(5L*idlePolls);}
                    else Thread.sleep(dns?80:40);
                }else idlePolls=0;
            }
        }catch(Exception failed){
            if(turn&&!closed&&!(failed instanceof InterruptedException))
                android.util.Log.w("igLA-Relay","TURN TCP stream failed at sequence "+seq+" ("+failed.getClass().getSimpleName()+")");
            // Closing the socket fails the TLS/HTTP request; no fallback.
        }
        finally{
            clients.remove(socket);
            if(opened&&!closed)try{exchange(3,id,++seq,new byte[0],0);}catch(Exception ignored){}
        }
    }
    private static void copyStream(InputStream in,OutputStream out)throws IOException{
        byte[] bytes=new byte[16384];int n;while((n=in.read(bytes))!=-1){out.write(bytes,0,n);out.flush();}
    }
    @Override public void close(){
        closed=true;
        for(NativeTurnTcp stream:tcpStreams)stream.close();
        tcpStreams.clear();
        if(dnstt!=null)dnstt.close();
        closeMasque();
        try{listener.close();}catch(IOException ignored){}
        synchronized(clients){for(Socket s:clients)try{s.close();}catch(IOException ignored){}}
        for(DatagramSocket s:datagrams)s.close();
        if(api!=null){api.dispatcher().cancelAll();api.connectionPool().evictAll();api.dispatcher().executorService().shutdown();}
        workers.shutdownNow();
    }
}
