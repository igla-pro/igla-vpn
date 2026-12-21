package pro.igla.vpn;

import org.json.*;
import org.junit.Test;
import java.net.URLEncoder;
import static org.junit.Assert.*;

public class CapabilityRegistryTest {
    private static final String BASE="vless://bf000d23-0752-40b4-affe-68f7707a9661@127.0.0.1:443?security=tls&sni=example.org&type=tcp";
    private static Profile fm(String settings) throws Exception {
        String json="{\"tcp\":[{\"type\":\"fragment\",\"settings\":"+settings+"}]}";
        return Profile.parse(BASE+"&fm="+URLEncoder.encode(json,"UTF-8"));
    }
    @Test public void fragmentIntervalAliasAndConflict() throws Exception {
        Profile a=fm("{\"packets\":\"tlshello\",\"length\":\"10-20\",\"interval\":\"10-20\",\"delay\":\"10-20\"}");
        Profile b=fm("{\"packets\":\"tlshello\",\"length\":\"10-20\",\"delay\":\"10-20\"}");
        assertTrue(CapabilityRegistry.equivalent(new JSONObject(XrayConfig.create(a)),new JSONObject(XrayConfig.create(b))));
        JSONObject settings=new JSONObject(XrayConfig.create(a)).getJSONArray("outbounds").getJSONObject(0)
            .getJSONObject("streamSettings").getJSONObject("finalmask").getJSONArray("tcp").getJSONObject(0).getJSONObject("settings");
        assertEquals("10-20",settings.getString("delay"));
        assertFalse(settings.has("interval"));
        try{XrayConfig.create(fm("{\"length\":\"10-20\",\"delay\":\"1\",\"interval\":\"2\"}"));fail("conflict accepted");}
        catch(XrayConfig.InvalidProfile expected){assertTrue(expected.getMessage().contains("interval"));}
    }
    @Test public void auditFindsConfigChangeAndNoEffect() throws Exception {
        Profile p=Profile.parse(BASE+"&iglaUnknownControl=1");
        CapabilityRegistry.Audit a=CapabilityRegistry.inspect(p,XrayConfig::create);
        assertEquals(CapabilityRegistry.Status.NO_CONFIG_EFFECT,a.fields.get("iglaUnknownControl"));
        assertEquals(CapabilityRegistry.Status.CONFIG_CHANGED,a.fields.get("sni"));
        assertEquals(CapabilityRegistry.Status.NO_CONFIG_EFFECT,a.fields.get("type"));
        assertTrue(a.error.isEmpty());
    }
    @Test public void auditFindsBlockerAndNestedAlias() throws Exception {
        Profile p=fm("{\"length\":\"10-20\",\"interval\":\"10-20\",\"delay\":\"10-20\"}");
        CapabilityRegistry.Audit sing=CapabilityRegistry.inspect(p,SingBoxConfig::create);
        assertEquals(CapabilityRegistry.Status.BLOCKER,sing.fields.get("fm"));
        assertTrue(sing.error.contains("fm"));
        CapabilityRegistry.Audit xray=CapabilityRegistry.inspect(p,XrayConfig::create);
        assertEquals(CapabilityRegistry.Status.NO_CONFIG_EFFECT,xray.fields.get("fm.tcp[0].settings.interval"));
        assertEquals(CapabilityRegistry.Status.CONFIG_CHANGED,xray.fields.get("fm"));
        assertEquals(CapabilityRegistry.Status.DEPENDENCY,xray.fields.get("fm.tcp[0].settings.length"));
    }
    @Test public void structuralComparisonIgnoresObjectOrder() throws Exception {
        assertTrue(CapabilityRegistry.equivalent(new JSONObject("{\"a\":1,\"b\":2}"),new JSONObject("{\"b\":2,\"a\":1}")));
        assertFalse(CapabilityRegistry.equivalent(new JSONArray("[1,2]"),new JSONArray("[2,1]")));
    }
}
