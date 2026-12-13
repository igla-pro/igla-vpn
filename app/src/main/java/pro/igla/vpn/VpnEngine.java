package pro.igla.vpn;

import java.util.Set;
import java.util.function.LongConsumer;

interface VpnEngine {
    String name();
    Set<String> protocols();
    String compile(Profile profile, boolean tunnel) throws XrayConfig.InvalidProfile;
    Session open(Runnable stopped, LongConsumer status);

    long probe(String config, String url) throws Exception;

    interface Session {
        // The service owns the FD. The engine may duplicate it, but must not close the original.
        void start(String config, int tunFd) throws Exception;
        void stop() throws Exception;
        boolean isRunning();
        long measure(String url) throws Exception;
    }
}
