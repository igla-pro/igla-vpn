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
        volatile String last="—";
        String summary() { return "Xray socket: DNS ok="+dnsOk.get()+" fail="+dnsFail.get()+", protect+bind ok="+protectOk.get()+" protect fail="+protectFail.get()+" bind/network fail="+bindFail.get()+" · "+last; }
    }
    private static volatile Stats stats=new Stats();
    static String diagnostic() { return stats.summary(); }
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
                            InetAddress[] addresses=owner.coreUnderlyingNetwork().getAllByName((String)args[0]);
                            ArrayList<String> result=new ArrayList<>();
                            for(InetAddress address:addresses) result.add(address.getHostAddress());
                            if(result.isEmpty()) { current.dnsFail.incrementAndGet(); current.last="endpoint DNS empty"; }
                            else current.dnsOk.incrementAndGet();
                            return String.join(",",result);
                        } catch(Exception e) {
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
    static void clear() {
        try {
            Class<?> callback=Class.forName(PREFIX+"SocketProtector");
            Class.forName(PREFIX+"Libv2ray").getMethod("setSocketProtector",callback).invoke(null,new Object[]{null});
        } catch(ReflectiveOperationException e) {
            throw new IllegalStateException("Cannot unregister protected Xray sockets",e);
        }
    }
}
