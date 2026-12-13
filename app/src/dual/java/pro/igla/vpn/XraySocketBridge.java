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
    static void install(VpnService service) {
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
                            if(!service.protect(fd)) return false;
                            try(ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(fd)) {
                                n.bindSocket(copy.getFileDescriptor());
                            }
                            return true;
                        } catch(Exception e) { return false; }
                    case "resolveHost":
                        try {
                            InetAddress[] addresses=owner.coreUnderlyingNetwork().getAllByName((String)args[0]);
                            ArrayList<String> result=new ArrayList<>();
                            for(InetAddress address:addresses) result.add(address.getHostAddress());
                            return String.join(",",result);
                        } catch(Exception e) { return ""; }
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
