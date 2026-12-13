package pro.igla.vpn;

import android.net.VpnService;

import java.util.Set;
import java.util.function.LongConsumer;

interface VpnEngine {
    String name();
    Set<String> protocols();
    String compile(Profile profile, boolean tunnel) throws XrayConfig.InvalidProfile;
    default boolean supportsProbe() { return true; }
    default boolean usesHostTun() { return true; }
    Session open(VpnService service, Runnable stopped, LongConsumer status);

    long probe(String config, String url) throws Exception;

    interface Session {
        // The service owns the FD. The engine may duplicate it, but must not close the original.
        void start(String config, int tunFd) throws Exception;
        void stop() throws Exception;
        default void dispose() throws Exception { stop(); }
        boolean isRunning();
        long measure(String url) throws Exception;
    }
}
