package pro.igla.vpn;

import android.net.VpnService;

import java.util.Set;
import java.util.function.LongConsumer;

interface VpnEngine {
    String name();
    default String version() { return ""; }
    Set<String> protocols();
    String compile(Profile profile, boolean tunnel) throws XrayConfig.InvalidProfile;
    default boolean supportsProbe() { return true; }
    default boolean usesHostTun() { return true; }
    Session open(VpnService service, Runnable stopped, LongConsumer status);

    long probe(String config, String url) throws Exception;
    /** Only adapters that can run without a VPN service are eligible. */
    default Session openSubscriptionProxy(android.content.Context context,android.net.Network network){
        if(!EngineManager.XRAY.equals(name()))throw new UnsupportedOperationException("Standalone proxy unavailable");
        return open(null,()->{},code->{});
    }

    interface Session {
        // The service owns the FD. The engine may duplicate it, but must not close the original.
        void start(String config, int tunFd) throws Exception;
        // Session-only engines can verify an outbound without establishing a TUN.
        default void startProxyScan(String config) throws Exception { start(config,-1); }
        default void startPreflight(String config) throws Exception {
            throw new UnsupportedOperationException("preflight unavailable");
        }
        default Checks.Result verify(java.util.function.BooleanSupplier cancelled) {
            return Checks.run(this::measure, cancelled);
        }
        void stop() throws Exception;
        default void dispose() throws Exception { stop(); }
        default String connectionDiagnostic() { return ""; }
        boolean isRunning();
        long measure(String url) throws Exception;
    }
}
