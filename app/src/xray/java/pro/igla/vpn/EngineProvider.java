package pro.igla.vpn;

import android.content.Context;

final class EngineProvider {
    static VpnEngine create(Context context) { return new XrayAdapter(context); }
}
