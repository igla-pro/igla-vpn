package pro.igla.vpn;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Derived only from the structured, internally generated sing-box tunnel config. */
final class PreflightConfig {
    private PreflightConfig() { }

    static String singBox(String tunnelConfig) throws JSONException {
        JSONObject root = new JSONObject(tunnelConfig);
        JSONObject route = root.getJSONObject("route");
        if (!"proxy".equals(route.getString("final")))
            throw new JSONException("Expected proxy-only route");
        JSONArray outbounds = root.getJSONArray("outbounds");
        if (outbounds.length() != 1 || !"proxy".equals(outbounds.getJSONObject(0).getString("tag"))
                || !"shadowsocks".equals(outbounds.getJSONObject(0).getString("type")))
            throw new JSONException("Expected a single Shadowsocks outbound");
        // No TUN, local proxy listener, or route referring to the removed TUN.
        root.put("inbounds", new JSONArray());
        route.remove("rules");
        return root.toString();
    }
}
