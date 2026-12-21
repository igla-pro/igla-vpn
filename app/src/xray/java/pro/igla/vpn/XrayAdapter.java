package pro.igla.vpn;

import android.content.Context;
import android.net.VpnService;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.function.LongConsumer;

import go.Seq;
import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

final class XrayAdapter implements VpnEngine {
    private static final Set<String> PROTOCOLS = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList("vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "socks", "wireguard")));
    private final Context context;
    private boolean initialized;

    XrayAdapter(Context context) { this.context = context; }

    private synchronized void initialize() {
        if (initialized) return;
        Seq.setContext(context);
        Libv2ray.initCoreEnv(context.getFilesDir().getAbsolutePath(), "");
        initialized = true;
    }

    @Override public String name() { return "Xray"; }
    @Override public Set<String> protocols() { return PROTOCOLS; }

    @Override public String compile(Profile profile, boolean tunnel) throws XrayConfig.InvalidProfile {
        return tunnel ? XrayConfig.create(profile) : XrayConfig.createProbe(profile);
    }

    @Override public Session open(VpnService service, Runnable stopped, LongConsumer status) {
        initialize();
        CoreController controller = Libv2ray.newCoreController(new CoreCallbackHandler() {
            @Override public long startup() { return 0; }
            @Override public long shutdown() {
                stopped.run();
                return 0;
            }
            @Override public long onEmitStatus(long code, String message) {
                if (code != 0) status.accept(code);
                return 0;
            }
        });
        return new Session() {
            @Override public void start(String config, int tunFd) throws Exception {
                try{XrayParameterRegistry.observe(context,config,Libv2ray.checkVersionX());}catch(Exception|LinkageError ignored){}
                controller.startLoop(config, tunFd);
            }
            @Override public void stop() throws Exception { controller.stopLoop(); }
            @Override public boolean isRunning() { return controller.getIsRunning(); }
            @Override public long measure(String url) throws Exception {
                return controller.measureDelay(url);
            }
        };
    }

    @Override public long probe(String config, String url) throws Exception {
        initialize();
        return Libv2ray.measureOutboundDelay(config, url);
    }
}
