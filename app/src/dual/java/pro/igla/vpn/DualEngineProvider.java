package pro.igla.vpn;

import android.content.Context;
import android.net.VpnService;
import java.util.Arrays;
import java.util.List;
import java.util.Collections;
import java.util.Set;
import java.util.function.LongConsumer;
import io.nekohasekai.libbox.Libbox;

final class EngineProvider {
    static List<VpnEngine> create(Context context) {
        VpnEngine sing = new VpnEngine() {
            @Override public String name() { return "sing-box"; }
            @Override public String version() {
                String v=Libbox.version();
                return "unknown".equals(v) ? "1.14.9 (исходники)" : v;
            }
            @Override public Set<String> protocols() { return SingBoxConfig.PROTOCOLS; }
            @Override public boolean supportsProbe() { return false; }
            @Override public boolean usesHostTun() { return false; }
            @Override public String compile(Profile profile, boolean tunnel) throws XrayConfig.InvalidProfile {
                return SingBoxAdapter.compileProfile(profile);
            }
            @Override public Session open(VpnService service, Runnable stopped, LongConsumer status) {
                return new SingBoxAdapter(service, stopped);
            }
            @Override public Session openSubscriptionProxy(Context context,android.net.Network network){
                return new SingBoxAdapter(context,network);
            }
            @Override public long probe(String config, String url) { throw SingBoxAdapter.unsupported(); }
        };
        return Arrays.asList(sing, new XrayAdapter(context));
    }
}
