package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import static org.junit.Assert.*;
public class DnsManagerTest {
    private RoutingSettings split(RoutingSettings.Mode m) {
        return new RoutingSettings(m,RoutingSettings.Apps.ALL,Arrays.asList("chosen.example"),
            Collections.emptyList(),Collections.emptyList(),false,Collections.emptyList());
    }
    @Test public void compileAndIsolate() throws Exception {
        DnsSettings d=new DnsSettings(true,true,false,"tcp://198.51.100.53:53","tcp://10.0.2.2:15353",
            DnsSettings.Strategy.IPV4,"static.example 192.0.2.44");
        assertEquals(d.hostText(),DnsSettings.deserialize(d.serialize()).hostText());
        Profile p=Profile.parse("socks://192.0.2.1:1080");
        for(boolean xray:new boolean[]{true,false}) {
            String base=xray?XrayConfig.create(p):SingBoxConfig.create(p);
            assertEquals(base,DnsManager.compile(base,xray,RoutingSettings.defaults(),DnsSettings.defaults()));
            for(RoutingSettings.Mode m:new RoutingSettings.Mode[]{RoutingSettings.Mode.SELECTED,RoutingSettings.Mode.EXCLUDED}) {
                RoutingSettings r=split(m);
                JSONObject j=new JSONObject(DnsManager.compile(RoutingManager.compile(base,xray,r),xray,r,d));
                JSONObject dns=j.getJSONObject("dns");
                assertTrue(dns.toString().contains("chosen.example"));
                assertTrue(dns.toString().contains("static.example"));
                if(xray) {
                    JSONArray rules=j.getJSONObject("routing").getJSONArray("rules");
                    assertEquals("proxy",rules.getJSONObject(0).getString("outboundTag"));
                    assertEquals("direct",rules.getJSONObject(1).getString("outboundTag"));
                    assertEquals("vpn-dns",rules.getJSONObject(2).getString("outboundTag"));
                    JSONArray out=j.getJSONArray("outbounds");
                    JSONObject dnsOutbound=out.getJSONObject(out.length()-1);
                    assertEquals("dns",dnsOutbound.getString("protocol"));
                    // Native default hijacks A/AAAA. No catch-all rule may
                    // accidentally override that behavior.
                    assertFalse(dnsOutbound.has("settings"));
                    assertEquals(m==RoutingSettings.Mode.SELECTED?"dns-domestic":"dns-remote",dns.getJSONArray("servers").getJSONObject(1).getString("tag"));
                } else {
                    assertEquals(m==RoutingSettings.Mode.SELECTED?"domestic-dns":"vpn-dns",dns.getString("final"));
                    JSONArray servers=dns.getJSONArray("servers");
                    JSONObject remote=servers.getJSONObject(0), domestic=servers.getJSONObject(1);
                    assertEquals("vpn-dns",remote.getString("tag"));
                    assertEquals("proxy",remote.getString("detour"));
                    assertEquals("domestic-dns",domestic.getString("tag"));
                    assertFalse("Native direct DNS dialer must not detour to empty direct",domestic.has("detour"));
                    assertTrue(j.getJSONObject("route").getBoolean("auto_detect_interface"));
                }
            }
        }
    }
    @Test public void combinedDefaultDohHasTwoTunnelOnlyResolvers() throws Exception {
        String base=XrayConfig.create(Profile.parse("socks://192.0.2.1:1080"));
        JSONObject j=new JSONObject(DnsManager.compileLive(base,true,RoutingSettings.defaults(),DnsSettings.defaults(),null,true));
        JSONArray servers=j.getJSONObject("dns").getJSONArray("servers");
        assertEquals(2,servers.length());
        for(int i=0;i<2;i++){
            JSONObject resolver=servers.getJSONObject(i);
            assertTrue(resolver.getString("address").startsWith("https://"));
            assertFalse(resolver.getBoolean("finalQuery"));
            JSONArray rules=j.getJSONObject("routing").getJSONArray("rules");
            boolean routed=false;
            for(int k=0;k<rules.length();k++){
                JSONObject rule=rules.getJSONObject(k);
                JSONArray tags=rule.optJSONArray("inboundTag");
                if(tags!=null&&resolver.getString("tag").equals(tags.optString(0))) {
                    assertEquals("proxy",rule.getString("outboundTag"));routed=true;
                }
            }
            assertTrue(routed);
        }
        assertEquals(base,DnsManager.compileLive(base,true,RoutingSettings.defaults(),DnsSettings.defaults(),null,false));
        String detail="Google · ошибка DNS\nTUN: HTTPS по IP работает, доменные HTTPS-запросы не прошли";
        assertTrue(ScanPolicy.tunDnsFailure(detail));
        ScanPolicy.Result r=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,detail).safeCombined();
        assertFalse(r.unsuitable());
        assertEquals(ScanPolicy.TUN_DNS_ERROR,ScanPolicy.displayError(r));
    }
    @Test public void dotAndFakeNeverSilentlyDowngraded() {
        DnsSettings dot=new DnsSettings(true,false,false,"tls://1.1.1.1","https://1.0.0.1",DnsSettings.Strategy.AUTO,"");
        assertFalse(dot.supports(true)); assertTrue(dot.supports(false));
        DnsSettings fake=new DnsSettings(true,false,true,"https://1.1.1.1","https://1.0.0.1",DnsSettings.Strategy.AUTO,"");
        assertFalse(fake.supports(true)); assertTrue(fake.supports(false));
    }
    @Test(expected=IllegalArgumentException.class) public void rejectResolverHostname() {new DnsSettings.Endpoint("https://dns.example/dns-query");}
    @Test(expected=IllegalArgumentException.class) public void rejectInsecureHttp() {new DnsSettings.Endpoint("http://1.1.1.1");}
}

