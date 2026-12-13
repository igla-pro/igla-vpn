package pro.igla.vpn;

import android.content.Context;

final class EngineProvider {
    static java.util.List<VpnEngine> create(Context context) { return java.util.Collections.singletonList(new XrayAdapter(context)); }
}
