package pro.igla.vpn;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** The system/mixed stack uses the next IP as its synthetic TCP peer.
 * 10.83.0.2/30 would make that peer the IPv4 broadcast address.
 * Keep both the host (.1) and synthetic peer (.2) usable in the subnet.
 */
final class SingBoxTunConfig {
    private SingBoxTunConfig() { }
    static JSONObject inbound() throws JSONException {
        return new JSONObject().put("type", "tun").put("tag", "tun")
                .put("address", new JSONArray().put("10.83.0.1/30").put("fd83:1::2/126"))
                .put("mtu", XrayConfig.MTU).put("auto_route", true).put("strict_route", true);
    }
}
