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
                    Map<String,String> targets=new HashMap<>();
                    for(int k=0;k<2;k++){
                        JSONObject rule=rules.getJSONObject(k);
                        targets.put(rule.getJSONArray("inboundTag").getString(0),rule.getString("outboundTag"));
                    }
                    assertEquals("proxy",targets.get("dns-remote"));
                    assertEquals("dns-source-direct",targets.get("dns-route-direct"));
                    assertEquals("vpn-dns",rules.getJSONObject(2).getString("outboundTag"));
                    JSONArray out=j.getJSONArray("outbounds");
                    JSONObject dnsOutbound=null;
                    for(int k=0;k<out.length();k++)if("vpn-dns".equals(out.getJSONObject(k).optString("tag")))dnsOutbound=out.getJSONObject(k);
                    assertNotNull(dnsOutbound);
                    assertEquals("dns",dnsOutbound.getString("protocol"));
                    // Native default hijacks A/AAAA. No catch-all rule may
                    // accidentally override that behavior.
                    assertFalse(dnsOutbound.has("settings"));
                    assertEquals(m==RoutingSettings.Mode.SELECTED?"dns-route-direct":"dns-remote",dns.getJSONArray("servers").getJSONObject(1).getString("tag"));
                } else {
                    assertEquals(m==RoutingSettings.Mode.SELECTED?"dns-route-direct":"vpn-dns",dns.getString("final"));
                    JSONArray servers=dns.getJSONArray("servers");
                    JSONObject remote=null, domestic=null;
                    for(int k=0;k<servers.length();k++){
                        JSONObject server=servers.getJSONObject(k);
                        if("vpn-dns".equals(server.optString("tag")))remote=server;
                        if("dns-route-direct".equals(server.optString("tag")))domestic=server;
                    }
                    assertNotNull(remote);assertNotNull(domestic);
                    assertEquals("vpn-dns",remote.getString("tag"));
                    assertEquals("proxy",remote.getString("detour"));
                    assertEquals("dns-route-direct",domestic.getString("tag"));
                    assertFalse("Native direct DNS dialer must not detour to empty direct",domestic.has("detour"));
                    assertEquals("198.51.100.53",remote.getString("server"));
                    assertEquals("10.0.2.2",domestic.getString("server"));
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
    @Test public void dotAndFakeNeverSilentlyDowngraded() throws Exception {
        DnsSettings dot=new DnsSettings(true,false,false,"tls://1.1.1.1","https://1.0.0.1",DnsSettings.Strategy.AUTO,"");
        assertTrue(dot.supports(true)); assertTrue(dot.supports(false));
        String base=XrayConfig.create(Profile.parse("socks://192.0.2.1:1080"));
        JSONObject config=new JSONObject(DnsManager.compile(base,true,RoutingSettings.defaults(),dot));
        JSONArray out=config.getJSONArray("outbounds");
        JSONObject tls=null;
        for(int i=0;i<out.length();i++)if(out.getJSONObject(i).optString("tag").equals("dns-dot-dns-remote"))tls=out.getJSONObject(i);
        assertNotNull(tls);
        JSONObject stream=tls.getJSONObject("streamSettings");
        assertEquals("tls",stream.getString("security"));
        assertFalse(stream.getJSONObject("tlsSettings").getBoolean("allowInsecure"));
        assertEquals("proxy",stream.getJSONObject("sockopt").getString("dialerProxy"));
        DnsSettings fake=new DnsSettings(true,false,true,"https://1.1.1.1","https://1.0.0.1",DnsSettings.Strategy.AUTO,"");
        assertFalse(fake.supports(true)); assertTrue(fake.supports(false));
    }
    @Test(expected=IllegalArgumentException.class) public void rejectResolverHostname() {new DnsSettings.Endpoint("https://dns.example/dns-query");}
    @Test(expected=IllegalArgumentException.class) public void rejectInsecureHttp() {new DnsSettings.Endpoint("http://1.1.1.1");}
    @Test public void searchProxyUsesVpnDnsWithoutTun() throws Exception {
        Profile p=Profile.parse("socks://192.0.2.1:1080");
        for(boolean xray:new boolean[]{true,false}){
            JSONObject base=new JSONObject(xray?XrayConfig.create(p):PreflightConfig.singBox(SingBoxConfig.create(p)));
            if(xray){
                base.put("outbounds",new JSONArray().put(base.getJSONArray("outbounds").getJSONObject(0)));
                base.remove("routing");base.remove("dns");
            }
            base.put("inbounds",new JSONArray().put(new JSONObject().put("tag","scan-http")
                .put(xray?"protocol":"type","http")));
            DnsSettings settings=new DnsSettings(true,false,false,"tcp://198.51.100.53:53",
                "https://1.0.0.1/dns-query",DnsSettings.Strategy.IPV4,"static.example 192.0.2.44");
            JSONObject result=new JSONObject(DnsManager.compileScanProxy(base.toString(),xray,settings,null));
            assertEquals(1,result.getJSONArray("inbounds").length());
            assertEquals("scan-http",result.getJSONArray("inbounds").getJSONObject(0).getString("tag"));
            JSONObject dns=result.getJSONObject("dns");
            assertTrue(dns.toString().contains("198.51.100.53"));
            assertTrue(dns.toString().contains("static.example"));
            if(xray){
                JSONArray out=result.getJSONArray("outbounds");
                assertEquals(1,out.length());
                assertEquals("ForceIPv4",out.getJSONObject(0).getString("targetStrategy"));
                assertEquals(new JSONObject(base.getJSONArray("outbounds").getJSONObject(0).toString())
                    .put("targetStrategy","ForceIPv4").toString(),out.getJSONObject(0).toString());
                assertEquals("UseIPv4",dns.getString("queryStrategy"));
                JSONArray rules=result.getJSONObject("routing").getJSONArray("rules");
                assertEquals("dns-remote",rules.getJSONObject(0).getJSONArray("inboundTag").getString(0));
                assertEquals("proxy",rules.getJSONObject(0).getString("outboundTag"));
                assertEquals("scan-http",rules.getJSONObject(1).getJSONArray("inboundTag").getString(0));
                assertEquals("proxy",rules.getJSONObject(1).getString("outboundTag"));
            }else{
                assertEquals("ipv4_only",dns.getString("strategy"));
                assertEquals("proxy",dns.getJSONArray("servers").getJSONObject(0).getString("detour"));
                JSONObject route=result.getJSONObject("route");
                assertEquals("proxy",route.getString("final"));
                JSONObject resolve=route.getJSONArray("rules").getJSONObject(0);
                assertEquals("scan-http",resolve.getString("inbound"));
                assertEquals("resolve",resolve.getString("action"));
                assertFalse(resolve.has("server"));
            }
            assertEquals(base.toString(),DnsManager.compileScanProxy(base.toString(),xray,DnsSettings.defaults(),null));
        }
    }
}
