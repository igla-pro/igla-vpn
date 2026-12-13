package pro.igla.vpn;

import android.content.Context;
import android.net.VpnService;
import java.util.function.BooleanSupplier;
import java.util.function.LongConsumer;

final class EngineManager {
    private final VpnEngine engine;

    EngineManager(Context context) { engine = EngineProvider.create(context); }

    String compile(Profile profile, boolean tunnel) throws XrayConfig.InvalidProfile {
        if (!engine.protocols().contains(profile.protocol)) {
            throw new XrayConfig.InvalidProfile("Протокол не поддерживается ядром " + engine.name());
        }
        return engine.compile(profile, tunnel);
    }

    String name() { return engine.name(); }
    boolean supportsProbe() { return engine.supportsProbe(); }
    boolean usesHostTun() { return engine.usesHostTun(); }

    VpnEngine.Session open(VpnService service, Runnable stopped, LongConsumer status) {
        return engine.open(service, stopped, status);
    }

    Checks.Result probe(Profile profile, BooleanSupplier cancelled) throws Exception {
        String config = compile(profile, false);
        return Checks.run(url -> engine.probe(config, url), cancelled);
    }
}
