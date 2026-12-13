package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import org.json.JSONObject;

public class XrayScanProxyTest {
    @Test public void rangeMustBeExact() {
        assertTrue(XrayScanProxy.validRange(262144,"bytes 0-262143/104857600",262144,null));
        assertFalse(XrayScanProxy.validRange(262144,"bytes 0-262143/104857600",-1,null));
        assertFalse(XrayScanProxy.validRange(262144,"bytes 0-262143/104857600",262144,"gzip"));
        assertFalse(XrayScanProxy.validRange(262144,"bytes 1-262144/104857600",262144,null));
    }
    @Test public void speedResolutionOnlyChangesSsSpeedDestination() throws Exception {
        JSONObject root=new JSONObject(XrayConfig.create(Profile.parse("ss://aes-256-gcm:test@192.0.2.1:8388#test")));
        String primary=root.getJSONArray("outbounds").getJSONObject(0).toString();
        String dns=root.getJSONObject("dns").toString();
        String oldRule=root.getJSONObject("routing").getJSONArray("rules").getJSONObject(0).toString();
        XrayScanProxy.routeSpeedTarget(root);
        assertEquals(primary,root.getJSONArray("outbounds").getJSONObject(0).toString());
        assertEquals(dns,root.getJSONObject("dns").toString());
        JSONObject clone=root.getJSONArray("outbounds").getJSONObject(2);
        assertEquals("scan-resolved",clone.getString("tag"));
        assertEquals("ForceIPv4v6",clone.getString("targetStrategy"));
        assertEquals(new JSONObject(primary).getJSONObject("settings").toString(),clone.getJSONObject("settings").toString());
        org.json.JSONArray rules=root.getJSONObject("routing").getJSONArray("rules");
        assertEquals("scan-http",rules.getJSONObject(0).getJSONArray("inboundTag").getString(0));
        assertEquals("full:fsn1-speed.hetzner.com",rules.getJSONObject(0).getJSONArray("domain").getString(0));
        assertEquals("full:nbg1-speed.hetzner.com",rules.getJSONObject(0).getJSONArray("domain").getString(1));
        assertEquals("full:hel1-speed.hetzner.com",rules.getJSONObject(0).getJSONArray("domain").getString(2));
        assertEquals("scan-resolved",rules.getJSONObject(0).getString("outboundTag"));
        assertEquals(oldRule,rules.getJSONObject(1).toString());
    }
    @Test public void otherProtocolsAreNotDuplicated() throws Exception {
        JSONObject root=new JSONObject("{\"outbounds\":[{\"protocol\":\"wireguard\",\"tag\":\"proxy\"}],\"dns\":{}}");
        String before=root.toString();
        XrayScanProxy.routeSpeedTarget(root);
        assertEquals(before,root.toString());
    }
    @Test public void inboundIsLoopbackAndAuthenticated() throws Exception {
        XrayScanProxy p=new XrayScanProxy();
        try {
            JSONObject entry=new JSONObject(p.configure("{\"inbounds\":[]}")).getJSONArray("inbounds").getJSONObject(0);
            assertEquals("127.0.0.1",entry.getString("listen"));
            assertEquals("http",entry.getString("protocol"));
            JSONObject settings=entry.getJSONObject("settings");
            assertFalse(settings.getBoolean("allowTransparent"));
            JSONObject account=settings.getJSONArray("accounts").getJSONObject(0);
            assertTrue(account.getString("user").length()>20);
            assertTrue(account.getString("pass").length()>20);
            assertNotEquals(account.getString("user"),account.getString("pass"));
        } finally { p.close(); }
    }
}
