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
