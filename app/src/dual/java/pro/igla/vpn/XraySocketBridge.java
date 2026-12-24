package pro.igla.vpn;

import android.net.VpnService;
import android.net.Network;
import android.os.ParcelFileDescriptor;
import java.lang.reflect.*;
import java.net.InetAddress;
import java.util.ArrayList;

/** Private protected-native variant; legacy dual AAR has no callback API. */
final class XraySocketBridge {
    private static final String PREFIX="io.nekohasekai.libv2ray.";
    private XraySocketBridge(){}
    private static final class Stats {
        final java.util.concurrent.atomic.AtomicInteger dnsOk=new java.util.concurrent.atomic.AtomicInteger(), dnsFail=new java.util.concurrent.atomic.AtomicInteger(), protectOk=new java.util.concurrent.atomic.AtomicInteger(), protectFail=new java.util.concurrent.atomic.AtomicInteger(), bindFail=new java.util.concurrent.atomic.AtomicInteger();
        final java.util.concurrent.atomic.AtomicLong ownerOk=new java.util.concurrent.atomic.AtomicLong(),ownerUnknown=new java.util.concurrent.atomic.AtomicLong();
        volatile String last="—";
        java.util.Set<String> endpoints=java.util.Collections.emptySet();
        final java.util.Map<String,CachedAnswer> endpointCache=new java.util.HashMap<>();
        String summary() { return "Xray socket: DNS ok="+dnsOk.get()+" fail="+dnsFail.get()+", protect+bind ok="+protectOk.get()+" protect fail="+protectFail.get()+" bind/network fail="+bindFail.get()+", app owner ok="+ownerOk.get()+" unknown="+ownerUnknown.get()+" · "+last; }
    }
    private static volatile Stats stats=new Stats();
    static String diagnostic() { return stats.summary(); }
    private static final class CachedAnswer {
        final EndpointDoh.Answer answer; final long expires;
        CachedAnswer(EndpointDoh.Answer answer,long expires){this.answer=answer;this.expires=expires;}
    }
    /** Restrict the encrypted DNS fallback to server addresses in the generated
     * outbound. The native dialer may also resolve direct app destinations. */
    static void configureEndpointFallback(String config) throws org.json.JSONException {
        if(android.os.Build.VERSION.SDK_INT<29)return;
        java.util.Set<String> allowed=new java.util.HashSet<>();
        org.json.JSONArray out=new org.json.JSONObject(config).getJSONArray("outbounds");
        for(int i=0;i<out.length();i++){
            org.json.JSONObject item=out.getJSONObject(i);
            String tag=item.optString("tag");
            if(!"proxy".equals(tag)&&!ChainSettings.ENTRY.equals(tag))continue;
            org.json.JSONObject settings=item.optJSONObject("settings");
            if(settings==null)continue;
            String host=EndpointDoh.normalize(settings.optString("address"));
            if(!host.isEmpty())allowed.add(host);
        }
        Stats current=stats;
        synchronized(current){current.endpoints=allowed;current.endpointCache.clear();}
    }
    private static EndpointDoh.Answer fallbackDoh(Stats current,TunnelService owner,Network n,String host) throws java.io.IOException {
        String normalized=EndpointDoh.normalize(host);
        synchronized(current){
            if(!current.endpoints.contains(normalized))return null;
            if(!n.equals(owner.coreUnderlyingNetwork()))throw new java.io.IOException("underlying network changed");
            String key=n.toString()+"/"+normalized;
            long now=android.os.SystemClock.elapsedRealtime();
            CachedAnswer cached=current.endpointCache.get(key);
            if(cached!=null&&cached.expires>now)return cached.answer;
            EndpointDoh.Answer answer=EndpointDoh.resolve(n,normalized);
            if(!n.equals(owner.coreUnderlyingNetwork()))throw new java.io.IOException("underlying network changed");
            if(current.endpointCache.size()>=8)current.endpointCache.clear();
            if(answer.ttlMs>0)current.endpointCache.put(key,new CachedAnswer(answer,android.os.SystemClock.elapsedRealtime()+answer.ttlMs));
            return answer;
        }
    }
    private static final class FreshAnswer {
        final java.util.List<InetAddress> addresses; final String reason;
        FreshAnswer(java.util.List<InetAddress> addresses,String reason){this.addresses=addresses;this.reason=reason;}
    }
    /** Retry a failed cached lookup using Android's resolver on the SAME
     * non-VPN network. No public DNS override or unbound/direct socket. */
    @android.annotation.TargetApi(29)
    private static final class FreshDns {
        static FreshAnswer resolve(Network network,String host) throws InterruptedException {
            android.os.CancellationSignal cancel=new android.os.CancellationSignal();
            java.util.concurrent.CompletableFuture<FreshAnswer> answer=new java.util.concurrent.CompletableFuture<>();
            try {
                android.net.DnsResolver.getInstance().query(network,host,
                    android.net.DnsResolver.FLAG_NO_CACHE_LOOKUP|android.net.DnsResolver.FLAG_NO_RETRY,
                    Runnable::run,cancel,new android.net.DnsResolver.Callback<java.util.List<InetAddress>>() {
                        @Override public void onAnswer(java.util.List<InetAddress> list,int rcode){
                            answer.complete(new FreshAnswer(rcode==0?list:java.util.Collections.emptyList(),"endpoint DNS fresh rcode="+rcode));
                        }
                        @Override public void onError(android.net.DnsResolver.DnsException error){
                            answer.complete(new FreshAnswer(java.util.Collections.emptyList(),"endpoint DNS fresh resolver error"));
                        }
                    });
                return answer.get(1800,java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch(java.util.concurrent.TimeoutException timeout){
                return new FreshAnswer(java.util.Collections.emptyList(),"endpoint DNS fresh timeout");
            } catch(java.util.concurrent.ExecutionException|RuntimeException failure){
                return new FreshAnswer(java.util.Collections.emptyList(),"endpoint DNS fresh failed");
            } finally {cancel.cancel();}
        }
    }
    static void install(VpnService service) {
        final Stats current=new Stats();
        stats=current;
        try {
            Class<?> callback=Class.forName(PREFIX+"SocketProtector");
            Class<?> lib=Class.forName(PREFIX+"Libv2ray");
            TunnelService owner=(TunnelService)service;
            Object adapter=Proxy.newProxyInstance(callback.getClassLoader(),new Class<?>[]{callback},(p,m,args)->{
                switch(m.getName()) {
                    case "protect":
                        int fd=((Number)args[0]).intValue();
                        try {
                            Network n=owner.coreUnderlyingNetwork();
                            // Binding the duplicate pins ONLY the core socket to
                            // the underlying network, leaving the app UID in TUN.
                            if(!service.protect(fd)) {
                                current.protectFail.incrementAndGet(); current.last="protect rejected";
                                return false;
                            }
                            try(ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(fd)) {
                                n.bindSocket(copy.getFileDescriptor());
                            }
                            current.protectOk.incrementAndGet(); return true;
                        } catch(Exception e) {
                            current.bindFail.incrementAndGet(); current.last="network/protect/bind: "+e.getClass().getSimpleName();
                            return false;
                        }
                    case "resolveHost":
                        try {
                            Network n=owner.coreUnderlyingNetwork();
                            String host=(String)args[0];
                            java.util.List<InetAddress> addresses;
                            try {
                                addresses=java.util.Arrays.asList(n.getAllByName(host));
                            } catch(java.net.UnknownHostException first){
                                if(android.os.Build.VERSION.SDK_INT<29)throw first;
                                FreshAnswer fresh=FreshDns.resolve(n,host);
                                if(!n.equals(owner.coreUnderlyingNetwork()))throw new java.io.IOException("underlying network changed");
                                addresses=fresh.addresses;
                                current.last=fresh.reason;
                                if(addresses.isEmpty()){
                                    EndpointDoh.Answer backup=fallbackDoh(current,owner,n,host);
                                    if(backup!=null){
                                        addresses=backup.addresses;
                                        current.last=fresh.reason+" · "+backup.reason;
                                    }
                                    if(addresses.isEmpty()){
                                        current.dnsFail.incrementAndGet();
                                        return "";
                                    }
                                }else current.last="endpoint DNS fresh resolved";
                            }
                            ArrayList<String> result=new ArrayList<>();
                            for(InetAddress address:addresses) result.add(address.getHostAddress());
                            if(result.isEmpty()) { current.dnsFail.incrementAndGet(); current.last="endpoint DNS empty"; }
                            else current.dnsOk.incrementAndGet();
                            return String.join(",",result);
                        } catch(Exception e) {
                            if(e instanceof InterruptedException)Thread.currentThread().interrupt();
                            current.dnsFail.incrementAndGet(); current.last="endpoint DNS: "+e.getClass().getSimpleName();
                            return "";
                        }
                    case "toString": return "igLA protected Xray sockets";
                    case "hashCode": return System.identityHashCode(p);
                    case "equals": return p==args[0];
                    default: throw new UnsupportedOperationException(m.getName());
                }
            });
            lib.getMethod("setSocketProtector",callback).invoke(null,adapter);
        } catch(ReflectiveOperationException e) {
            throw new IllegalStateException("Protected Xray native library unavailable",e);
        }
    }
    /** Installed only for a compiled app-routing configuration, before TUN reads. */
    static void configureAppOwner(VpnService service,String config)throws org.json.JSONException{
        boolean required=XrayAppRouting.required(config);
        if(!XrayAppRouting.available()){
            if(required)throw new IllegalStateException(XrayAppRouting.UNSUPPORTED);
            return;
        }
        final Stats current=stats;
        try{
            Class<?> callback=Class.forName(PREFIX+"AppOwner");
            Class<?> lib=Class.forName(PREFIX+"Libv2ray");
            Object adapter=required?Proxy.newProxyInstance(callback.getClassLoader(),new Class<?>[]{callback},(p,m,args)->{
                switch(m.getName()){
                    case "resolveAppOwner":
                        String pkg=resolveAppOwner((TunnelService)service,((Number)args[0]).intValue(),
                            (String)args[1],((Number)args[2]).intValue(),(String)args[3],((Number)args[4]).intValue());
                        if(pkg.isEmpty())current.ownerUnknown.incrementAndGet();
                        else current.ownerOk.incrementAndGet();
                        return pkg;
                    case "toString":return "igLA Android app owner";
                    case "hashCode":return System.identityHashCode(p);
                    case "equals":return p==args[0];
                    default:throw new UnsupportedOperationException(m.getName());
                }
            }):null;
            lib.getMethod("setAppOwner",callback).invoke(null,new Object[]{adapter});
        }catch(ReflectiveOperationException|LinkageError failure){
            throw new IllegalStateException("Cannot register Xray application owner",failure);
        }
    }
    @android.annotation.TargetApi(29)
    private static String resolveAppOwner(TunnelService service,int protocol,String source,int sourcePort,String destination,int destinationPort){
        if(!service.hasEngineTun()||(protocol!=6&&protocol!=17)||sourcePort<=0||sourcePort>65535||
                destinationPort<=0||destinationPort>65535)return "";
        try{
            android.net.ConnectivityManager cm=service.getSystemService(android.net.ConnectivityManager.class);
            if(cm==null)return "";
            java.net.InetSocketAddress from=new java.net.InetSocketAddress(android.net.InetAddresses.parseNumericAddress(source),sourcePort);
            java.net.InetSocketAddress to=new java.net.InetSocketAddress(android.net.InetAddresses.parseNumericAddress(destination),destinationPort);
            int uid=cm.getConnectionOwnerUid(protocol,from,to);
            // Android UIDs encode the user in blocks of 100000; shared/system\n            // resolver sockets do not identify the requesting application.\n            if(uid<0||(destinationPort==53&&uid%100000<10000))return "";
            String[] packages=service.getPackageManager().getPackagesForUid(uid);
            if(packages==null||packages.length!=1||packages[0]==null||
                !("android".equals(packages[0])||packages[0].matches("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+")))return "";
            return packages[0];
        }catch(RuntimeException unavailable){
            return "";
        }
    }
    static void clear() {
        try {
            if(XrayAppRouting.available()){
                Class<?> owner=Class.forName(PREFIX+"AppOwner");
                Class.forName(PREFIX+"Libv2ray").getMethod("setAppOwner",owner).invoke(null,new Object[]{null});
            }
        }catch(ReflectiveOperationException|LinkageError failure){
            throw new IllegalStateException("Cannot unregister Xray application owner",failure);
        }finally{
            clearSocketProtector();
        }
    }
    private static void clearSocketProtector() {
        try {
            Class<?> callback=Class.forName(PREFIX+"SocketProtector");
            Class.forName(PREFIX+"Libv2ray").getMethod("setSocketProtector",callback).invoke(null,new Object[]{null});
        } catch(ReflectiveOperationException e) {
            throw new IllegalStateException("Cannot unregister protected Xray sockets",e);
        }
    }
}
