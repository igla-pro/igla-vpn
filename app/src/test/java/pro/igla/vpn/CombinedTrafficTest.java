package pro.igla.vpn;

import org.json.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class CombinedTrafficTest {
    private final RoutingSettings routing=RoutingSettings.defaults();
    private final DnsSettings defaults=DnsSettings.defaults();
    private String base(boolean xray)throws Exception {
        Profile p=Profile.parse("vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?type=tcp&security=tls&sni=example.com");
        Profile local=Profile.parse("socks://127.0.0.1:12345#ByeDPI");
        return ChainSettings.compileByeDpi(xray?XrayConfig.create(p):SingBoxConfig.create(p),
            xray?XrayConfig.create(local):SingBoxConfig.create(local),xray);
    }
    @Test public void combinedXrayUsesTunnelDohForEveryUdpPolicy()throws Exception{
        String source=base(true);
        for(ByeDpiUdpPolicy policy:ByeDpiUdpPolicy.values()){
            JSONObject root=new JSONObject(policy.applyCombined(DnsManager.compileLive(source,true,routing,defaults,null,true),true));
            JSONObject dns=root.getJSONObject("dns").getJSONArray("servers").getJSONObject(0);
            assertTrue(dns.getString("address").startsWith("https://1.1.1.1"));
            assertEquals("dns-remote",dns.getString("tag"));
            JSONArray rules=root.getJSONObject("routing").getJSONArray("rules");
            assertEquals("1-52,54-65535",rules.getJSONObject(0).getString("port"));
            assertEquals("proxy",rules.getJSONObject(1).getString("outboundTag"));
            assertEquals("dns-remote",rules.getJSONObject(1).getJSONArray("inboundTag").getString(0));
            assertEquals("vpn-dns",rules.getJSONObject(2).getString("outboundTag"));
            assertEquals("53",rules.getJSONObject(2).getString("port"));
            JSONArray out=root.getJSONArray("outbounds");
            assertTrue(ChainSettings.validPair(out.getJSONObject(0),out.getJSONObject(1),true));
        }
        assertTrue(DnsManager.combinedDefaultDoh(true,true,defaults));
    }
    @Test public void explicitDnsAndOtherModesAreNotChanged()throws Exception{
        String xray=base(true),sing=base(false);
        assertEquals(xray,DnsManager.compileLive(xray,true,routing,defaults,null,false));
        assertEquals(sing,DnsManager.compileLive(sing,false,routing,defaults,null,true));
        assertFalse(DnsManager.combinedDefaultDoh(true,false,defaults));
        DnsSettings custom=new DnsSettings(true,false,false,"tcp://198.51.100.53:53","https://1.1.1.1",DnsSettings.Strategy.IPV4,"");
        assertFalse(DnsManager.combinedDefaultDoh(true,true,custom));
        assertEquals(DnsManager.compile(xray,true,routing,custom),DnsManager.compileLive(xray,true,routing,custom,null,true));
    }
}
