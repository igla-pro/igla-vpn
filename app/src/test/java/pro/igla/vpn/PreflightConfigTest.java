package pro.igla.vpn;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import static org.junit.Assert.*;

public class PreflightConfigTest {
    @Test public void preflightKeepsProxyAndDnsButRemovesTunAndTunRules() throws Exception {
        JSONObject proxy = new JSONObject().put("type", "shadowsocks").put("tag", "proxy");
        JSONObject dns = new JSONObject().put("final", "vpn-dns");
        JSONObject root = new JSONObject()
                .put("inbounds", new JSONArray().put(new JSONObject().put("type", "tun")))
                .put("outbounds", new JSONArray().put(proxy))
                .put("dns", dns)
                .put("route", new JSONObject().put("final", "proxy").put("auto_detect_interface", true)
                        .put("rules", new JSONArray().put(new JSONObject().put("inbound", "tun"))));
        JSONObject probe = new JSONObject(PreflightConfig.singBox(root.toString()));
        assertEquals(0, probe.getJSONArray("inbounds").length());
        assertEquals(1, probe.getJSONArray("outbounds").length());
        assertEquals("shadowsocks", probe.getJSONArray("outbounds").getJSONObject(0).getString("type"));
        assertEquals("vpn-dns", probe.getJSONObject("dns").getString("final"));
        assertEquals("proxy", probe.getJSONObject("route").getString("final"));
        assertTrue(probe.getJSONObject("route").getBoolean("auto_detect_interface"));
        assertFalse(probe.getJSONObject("route").has("rules"));
    }

    @Test(expected = org.json.JSONException.class)
    public void refusesDirectFinalRoute() throws Exception {
        PreflightConfig.singBox("{\"route\":{\"final\":\"direct\"},\"outbounds\":[]}");
    }
}
