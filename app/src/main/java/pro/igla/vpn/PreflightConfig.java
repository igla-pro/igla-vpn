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
        JSONArray endpoints=root.optJSONArray("endpoints");
        boolean normal=outbounds.length()==1 && (endpoints==null||endpoints.length()==0)
            && "proxy".equals(outbounds.getJSONObject(0).optString("tag"))
            && SingBoxConfig.isProxyType(outbounds.getJSONObject(0).optString("type"));
        boolean wireguard=outbounds.length()==0 && endpoints!=null && endpoints.length()==1
            && "proxy".equals(endpoints.getJSONObject(0).optString("tag"))
            && "wireguard".equals(endpoints.getJSONObject(0).optString("type"))
            && !endpoints.getJSONObject(0).optBoolean("system",true);
        boolean chain=outbounds.length()==2 && (endpoints==null||endpoints.length()==0)
            && ChainSettings.validPair(outbounds.getJSONObject(0),outbounds.getJSONObject(1),false);
        if(!normal&&!wireguard&&!chain) throw new JSONException("Expected proxy outbound, WireGuard endpoint or validated two-hop chain");
        // No TUN, local proxy listener, or route referring to the removed TUN.
        root.put("inbounds", new JSONArray());
        route.remove("rules");
        return root.toString();
    }
}
