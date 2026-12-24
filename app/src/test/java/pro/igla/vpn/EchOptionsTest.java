package pro.igla.vpn;

import org.json.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class EchOptionsTest {
    static String xray() throws Exception {
        return new JSONObject().put("outbounds",new JSONArray().put(new JSONObject().put("tag","proxy")
            .put("streamSettings",new JSONObject().put("security","tls").put("tlsSettings",
                new JSONObject().put("serverName","vpn.example.org"))))).toString();
    }
    static JSONObject xrayTls(String config) throws Exception {
        return new JSONObject(config).getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").getJSONObject("tlsSettings");
    }
    @Test public void automaticAndOffXray() throws Exception {
        String auto=EchOptions.apply(xray(),true,EchOptions.Mode.AUTO,EchOptions.DEFAULT_DOH);
        assertTrue(xrayTls(auto).getString("echConfigList").startsWith("https://"));
        assertFalse(xrayTls(EchOptions.apply(auto,true,EchOptions.Mode.OFF,EchOptions.DEFAULT_DOH)).has("echConfigList"));
    }
    @Test public void profileModeRetainsOriginal() throws Exception {
        String original=xray();
        assertEquals(original,EchOptions.apply(original,true,EchOptions.Mode.PROFILE,EchOptions.DEFAULT_DOH));
    }
    @Test(expected=XrayConfig.InvalidProfile.class) public void staticRequiresConfig() throws Exception {
        EchOptions.apply(xray(),true,EchOptions.Mode.STATIC,EchOptions.DEFAULT_DOH);
    }
    @Test public void autoSingUsesBootstrap() throws Exception {
        JSONObject proxy=new JSONObject().put("tag","proxy").put("server","vpn.example.org").put("tls",new JSONObject().put("enabled",true));
        JSONObject root=new JSONObject().put("outbounds",new JSONArray().put(proxy)).put("dns",new JSONObject().put("servers",new JSONArray()));
        JSONObject auto=new JSONObject(EchOptions.apply(root.toString(),false,EchOptions.Mode.AUTO,EchOptions.DEFAULT_DOH));
        JSONObject result=auto.getJSONArray("outbounds").getJSONObject(0);
        assertTrue(result.getJSONObject("tls").getJSONObject("ech").getBoolean("enabled"));
        assertFalse(result.getJSONObject("tls").getJSONObject("ech").has("config"));
        assertEquals("ech-bootstrap",result.getString("domain_resolver"));
        assertEquals("ech-bootstrap",auto.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).getString("tag"));
    }
    @Test public void settingsMigrationAndRoundtrip() throws Exception {
        ConnectionSettings settings=ConnectionSettings.defaults();
        assertEquals(EchOptions.Mode.PROFILE,ConnectionSettings.deserialize(settings.serialize()).echMode);
        JSONObject json=new JSONObject(settings.serialize()).put("echMode","AUTO");
        assertEquals(EchOptions.Mode.AUTO,ConnectionSettings.deserialize(json.toString()).withOptionalMask(0).echMode);
    }
}
