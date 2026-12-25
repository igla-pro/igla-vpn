package pro.igla.vpn;

import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import java.net.Socket;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import io.nekohasekai.libbox.BridgeOptions;
import io.nekohasekai.libbox.BridgeSession;
import io.nekohasekai.libbox.ConnectionOwner;
import io.nekohasekai.libbox.InterfaceUpdateListener;
import io.nekohasekai.libbox.Libbox;
import io.nekohasekai.libbox.LocalDNSTransport;
import io.nekohasekai.libbox.NeighborUpdateListener;
import io.nekohasekai.libbox.NetworkInterface;
import io.nekohasekai.libbox.NetworkInterfaceIterator;
import io.nekohasekai.libbox.Notification;
import io.nekohasekai.libbox.PlatformInterface;
import io.nekohasekai.libbox.PlatformUser;
import io.nekohasekai.libbox.RoutePrefix;
import io.nekohasekai.libbox.RoutePrefixIterator;
import io.nekohasekai.libbox.ShellSession;
import io.nekohasekai.libbox.StringIterator;
import io.nekohasekai.libbox.TunOptions;
import io.nekohasekai.libbox.WIFIState;

final class SingBoxPlatform implements PlatformInterface, AutoCloseable {
    private final VpnService service;
    private final android.content.Context context;
    private final Network bootstrapNetwork;
    private final ConnectivityManager connectivity;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private static final class Monitor {
        final InterfaceUpdateListener listener;
        final CountDownLatch announced = new CountDownLatch(1);
        volatile boolean ready;
        Monitor(InterfaceUpdateListener listener) { this.listener = listener; }
    }
    private volatile Monitor monitor;
    private final TunnelService owner;
    private boolean closed;
    private boolean opened;
    private boolean preflight;
    private volatile boolean resolveAppOwner;

    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) { publishInterface(); }
        @Override public void onLost(Network network) { publishInterface(); }
        @Override public void onLinkPropertiesChanged(Network network, LinkProperties links) { publishInterface(); }
        @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) { publishInterface(); }
    };

    SingBoxPlatform(VpnService service) {
        this.service = service;
        this.context=service;
        this.bootstrapNetwork=null;
        this.owner = (TunnelService) service;
        connectivity = service.getSystemService(ConnectivityManager.class);
    }

    SingBoxPlatform(android.content.Context context,Network network){
        this.service=null;this.owner=null;this.context=context.getApplicationContext();
        this.bootstrapNetwork=java.util.Objects.requireNonNull(network);
        connectivity=context.getSystemService(ConnectivityManager.class);
    }
    private Network requireBootstrapNetwork()throws IOException{
        NetworkCapabilities caps=connectivity.getNetworkCapabilities(bootstrapNetwork);
        if(!bootstrapNetwork.equals(connectivity.getActiveNetwork())||caps==null||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||
            ((IglaApp)context).state!=IglaApp.State.IMPORTING)throw new IOException("Network changed");
        for(Network n:connectivity.getAllNetworks()){
            NetworkCapabilities c=connectivity.getNetworkCapabilities(n);
            if(c!=null&&c.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new IOException("VPN present");
        }
        return bootstrapNetwork;
    }

    @Override public synchronized int openTun(TunOptions options) throws Exception {
        if (service==null || closed || opened || preflight) throw new IllegalStateException("TUN lease unavailable");
        if (!options.getAutoRoute() || options.isHTTPProxyEnabled()) throw SingBoxAdapter.unsupported();
        VpnService.Builder builder = service.new Builder().setSession("igLA VPN").setMtu(options.getMTU());
        addAddresses(builder, options.getInet4Address());
        addAddresses(builder, options.getInet6Address());
        builder.addRoute("0.0.0.0", 0).addRoute("::", 0);
        StringIterator dns = options.getDNSServerAddress();
        if (dns == null || !dns.hasNext()) throw new IOException("libbox provided no VPN DNS address");
        while (dns.hasNext()) builder.addDnsServer(dns.next());
        // Generated profiles all use the same TUN options. Reuse the original after
        // the previous libbox instance has closed its duplicate.
        int fd=owner.engineTun(builder,false);
        opened = true;
        return fd;
    }

    private static void addAddresses(VpnService.Builder builder, RoutePrefixIterator prefixes) {
        while (prefixes != null && prefixes.hasNext()) {
            RoutePrefix prefix = prefixes.next();
            builder.addAddress(prefix.address(), prefix.prefix());
        }
    }

    synchronized void prepareStart(boolean preflight) {
        opened = false;
        this.preflight = preflight;
        resolveAppOwner=owner!=null&&!preflight&&owner.needsAppOwner();
    }

    synchronized boolean openedThisStart() { return opened; }

    @Override public boolean usePlatformAutoDetectInterfaceControl() { return true; }

    // Initial outbound-only probe runs before Android establishes our TUN.
    // Use only the app's current ordinary default network. Never select another
    // network to circumvent a foreign VPN or Android lockdown. During switching
    // (the original TUN is retained) and the real tunnel, protect remains mandatory.
    private synchronized Network initialProbeNetwork() throws IOException {
        if(bootstrapNetwork!=null)return requireBootstrapNetwork();
        if (!preflight || owner.hasEngineTun()) return null;
        if (VpnService.prepare(service) != null)
            throw new IOException("VPN permission revoked");
        if(owner.systemLockdown())return owner.coreUnderlyingNetwork();
        return owner.coreUnderlyingNetwork();
    }

    @Override public void autoDetectInterfaceControl(int fd) throws IOException {
        Network network = initialProbeNetwork();
        if (network != null) {
            if(owner!=null&&owner.systemLockdown()&&!service.protect(fd))throw new IOException("lockdown socket protection failed");
            // Duplicate for Java ownership; close only the duplicate, not the Go fd.
            try (ParcelFileDescriptor duplicate = ParcelFileDescriptor.fromFd(fd)) {
                network.bindSocket(duplicate.getFileDescriptor());
            }
        } else if (!service.protect(fd)) {
            throw new IOException("libbox socket protection failed");
        }
    }

    void prepareDiagnosticSocket(Socket socket) throws IOException {
        // Ensure the Java socket has a real fd before either Android API is called.
        socket.bind(null);
        Network network = initialProbeNetwork();
        if (network != null) {if(owner!=null&&owner.systemLockdown()&&!service.protect(socket))throw new IOException("lockdown socket protection failed");network.bindSocket(socket);}
        else if (!service.protect(socket)) throw new IOException("socket protection failed");
    }

    @Override public synchronized void startDefaultInterfaceMonitor(InterfaceUpdateListener target) {
        if (closed || monitor != null) throw new IllegalStateException("Interface monitor unavailable");
        Monitor generation = new Monitor(target);
        monitor = generation;
        try {
            connectivity.registerNetworkCallback(new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), callback, handler);
        } catch (RuntimeException failure) {
            monitor = null;
            generation.announced.countDown();
            throw failure;
        }
        handler.post(this::publishInterface);
    }

    @Override public synchronized void closeDefaultInterfaceMonitor(InterfaceUpdateListener target) {
        stopMonitor();
    }

    private void stopMonitor() {
        Monitor generation = monitor;
        if (generation == null) return;
        monitor = null;
        generation.announced.countDown();
        connectivity.unregisterNetworkCallback(callback);
    }

    private NetworkInterface selectedInterface() {
        try { return describe(bootstrapNetwork!=null?requireBootstrapNetwork():owner.coreUnderlyingNetwork()); }
        catch (IOException unavailable) { return null; }
    }

    private void publishInterface() {
        Monitor generation = monitor;
        if (generation == null) return;
        NetworkInterface active = selectedInterface();
        if (monitor != generation) return;
        if (active == null) {
            generation.ready = false;
            generation.listener.updateDefaultInterface("", -1, false, false);
        }
        else {
            generation.listener.updateDefaultInterface(active.getName(), active.getIndex(), active.getMetered(), false);
            generation.ready = true;
            generation.announced.countDown();
        }
    }

    // Wait outside the native start call and outside the main looper.
    void awaitDefaultInterface() throws Exception {
        Monitor generation = monitor;
        if (generation != null && Looper.myLooper() != Looper.getMainLooper())
            generation.announced.await(2500, TimeUnit.MILLISECONDS);
        if (generation == null || monitor != generation || !generation.ready)
            throw new IOException("no available network interface");
    }

    boolean defaultInterfaceReady() {
        Monitor generation = monitor;
        return generation != null && generation.ready;
    }

    private NetworkInterface describe(Network network) {
        if (network == null) return null;
        NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
        LinkProperties links = connectivity.getLinkProperties(network);
        if (caps == null || links == null || links.getInterfaceName() == null
                || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return null;
        try {
            java.net.NetworkInterface device = java.net.NetworkInterface.getByName(links.getInterfaceName());
            if (device == null || device.getIndex() <= 0 || !device.isUp() || device.isLoopback()) return null;
            NetworkInterface result = new NetworkInterface();
            result.setName(device.getName());
            result.setIndex(device.getIndex());
            result.setMTU(device.getMTU());
            // Required by libbox NetworkManager.UpdateInterfaces: interfaces
            // missing IFF_UP are discarded before the outbound dialer runs.
            result.setFlags(NetworkFlags.from(device.isUp(), device.isLoopback(),
                    device.isPointToPoint(), device.supportsMulticast()));
            List<String> addresses = new ArrayList<>();
            for (LinkAddress address : links.getLinkAddresses()) {
                addresses.add(address.getAddress().getHostAddress().split("%", 2)[0] + "/" + address.getPrefixLength());
            }
            result.setAddresses(strings(addresses));
            List<String> dns = new ArrayList<>();
            for (InetAddress address : links.getDnsServers()) dns.add(address.getHostAddress());
            result.setDNSServer(strings(dns));
            result.setMetered(!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
            result.setType(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? Libbox.InterfaceTypeWIFI
                    : caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? Libbox.InterfaceTypeCellular
                    : caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ? Libbox.InterfaceTypeEthernet
                    : Libbox.InterfaceTypeOther);
            return result;
        } catch (java.net.SocketException unavailable) {
            return null;
        }
    }

    private static StringIterator strings(List<String> values) {
        return new StringIterator() {
            private int index;
            @Override public boolean hasNext() { return index < values.size(); }
            @Override public int len() { return values.size() - index; }
            @Override public String next() { return values.get(index++); }
        };
    }

    @Override public NetworkInterfaceIterator getInterfaces() {
        List<NetworkInterface> interfaces = new ArrayList<>();
        NetworkInterface item = selectedInterface();
        if (item != null) interfaces.add(item);
        return new NetworkInterfaceIterator() {
            private int index;
            @Override public boolean hasNext() { return index < interfaces.size(); }
            @Override public NetworkInterface next() { return interfaces.get(index++); }
        };
    }

    @Override public synchronized void close() throws IOException {
        closed = true;
        stopMonitor(); // TUN belongs exclusively to TunnelService.
    }

    @Override public LocalDNSTransport localDNSTransport() { return null; }
    @Override public void clearDNSCache() { }
    @Override public boolean includeAllNetworks() { return false; }
    @Override public boolean underNetworkExtension() { return false; }
    @Override public boolean underAppStore() { return false; }
    @Override public void registerMyInterface(String name) { }
    @Override public WIFIState readWIFIState() { return null; }
    @Override public String tailscaleHostname() { return ""; }
    @Override public boolean usePlatformShell() { return false; }
    @Override public boolean usePlatformBridge() { return false; }
    @Override public void checkPlatformShell() { throw SingBoxAdapter.unsupported(); }
    @Override public BridgeSession createBridge(BridgeOptions options) { throw SingBoxAdapter.unsupported(); }
    @Override public ConnectionOwner findConnectionOwner(int protocol, String source, int sourcePort,
            String destination, int destinationPort) {
        // Android exposes the owner of flows handled by our active VPN (API 29+).
        // Unknown/ambiguous package ownership stays empty; routing rejects it
        // whenever application-specific rules are active.
        ConnectionOwner result=new ConnectionOwner();
        result.setUserId(-1);
        if(!resolveAppOwner||android.os.Build.VERSION.SDK_INT<29||connectivity==null||!owner.hasEngineTun()||
                (protocol!=6&&protocol!=17)||sourcePort<0||sourcePort>65535||destinationPort<0||destinationPort>65535)
            return result;
        try{
            java.net.InetSocketAddress from=new java.net.InetSocketAddress(android.net.InetAddresses.parseNumericAddress(source),sourcePort);
            java.net.InetSocketAddress to=new java.net.InetSocketAddress(android.net.InetAddresses.parseNumericAddress(destination),destinationPort);
            int uid=connectivity.getConnectionOwnerUid(protocol,from,to);
            // DNS emitted by Android system services may represent a different
            // caller. Never assign a system UID's port-53 queries to an app.
            if(uid<0||(destinationPort==53&&uid%100000<10000))return result;
            String[] packages=context.getPackageManager().getPackagesForUid(uid);
            // Shared UIDs cannot reliably be separated into individual apps.
            if(packages==null||packages.length!=1||packages[0]==null||packages[0].isEmpty())return result;
            result.setUserId(uid);
            result.setAndroidPackageNames(strings(java.util.Collections.singletonList(packages[0])));
        }catch(RuntimeException unavailable){
            result.setUserId(-1);
        }
        return result;
    }
    @Override public String lookupSFTPServer() { throw SingBoxAdapter.unsupported(); }
    @Override public PlatformUser lookupUser(String name) { throw SingBoxAdapter.unsupported(); }
    @Override public ShellSession openShellSession(PlatformUser user, String path, StringIterator environment,
            String term, int width, int height) { throw SingBoxAdapter.unsupported(); }
    @Override public String readSystemSSHHostKey() { throw SingBoxAdapter.unsupported(); }
    @Override public void sendNotification(Notification notification) { throw SingBoxAdapter.unsupported(); }
    @Override public void cancelNotification(String identifier, int id) { throw SingBoxAdapter.unsupported(); }
    @Override public void startNeighborMonitor(NeighborUpdateListener target) { throw SingBoxAdapter.unsupported(); }
    @Override public void closeNeighborMonitor(NeighborUpdateListener target) { throw SingBoxAdapter.unsupported(); }
}
