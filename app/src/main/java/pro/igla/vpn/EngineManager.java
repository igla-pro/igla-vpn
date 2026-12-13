package pro.igla.vpn;

import android.content.Context;
import java.util.function.BooleanSupplier;
import java.util.function.LongConsumer;

final class EngineManager {
    private final VpnEngine engine;

    EngineManager(Context context) { engine = new XrayAdapter(context); }

    String compile(Profile profile, boolean tunnel) throws XrayConfig.InvalidProfile {
        if (!engine.protocols().contains(profile.protocol)) {
            throw new XrayConfig.InvalidProfile("Протокол не поддерживается ядром " + engine.name());
        }
        return engine.compile(profile, tunnel);
    }

    VpnEngine.Session open(Runnable stopped, LongConsumer status) {
        return engine.open(stopped, status);
    }

    Checks.Result probe(Profile profile, BooleanSupplier cancelled) throws Exception {
        String config = compile(profile, false);
        return Checks.run(url -> engine.probe(config, url), cancelled);
    }
}
