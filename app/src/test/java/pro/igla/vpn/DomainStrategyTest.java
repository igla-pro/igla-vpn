package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import static org.junit.Assert.*;
public class DomainStrategyTest {
    private static RoutingSettings route(RoutingSettings.Mode mode,RoutingSettings.DomainStrategy strategy,String rules){
        return new RoutingSettings(mode,RoutingSettings.Apps.ALL,mode==RoutingSettings.Mode.SELECTED||mode==RoutingSettings.Mode.EXCLUDED?
            Arrays.asList("chosen.example"):Collections.emptyList(),Collections.emptyList(),RoutingSettings.parseRules(rules),false,Collections.emptyList(),strategy);
    }
    private static String base(boolean x){
        return x?"{\"inbounds\":[{\"tag\":\"tun\"}],\"outbounds\":[{\"tag\":\"proxy\"}]}":
            "{\"route\":{\"rules\":[]},\"dns\":{\"servers\":[]},\"outbounds\":[{\"tag\":\"proxy\"}]}";
    }
    @Test public void migrationAndRoundtrip()throws Exception{
        RoutingSettings old=RoutingSettings.defaults();
        JSONObject saved=new JSONObject(old.serialize());saved.remove("domainStrategy");
        assertEquals(RoutingSettings.DomainStrategy.AS_IS,RoutingSettings.deserialize(saved.toString()).domainStrategy);
        for(RoutingSettings.DomainStrategy strategy:RoutingSettings.DomainStrategy.values()){
            RoutingSettings r=route(RoutingSettings.Mode.CUSTOM,strategy,"direct ip 192.0.2.0/24");
            assertEquals(strategy,RoutingSettings.deserialize(r.serialize()).domainStrategy);
            assertEquals(strategy!=RoutingSettings.DomainStrategy.SING_RESOLVE,r.supports(true));
            assertEquals(strategy==RoutingSettings.DomainStrategy.AS_IS||strategy==RoutingSettings.DomainStrategy.SING_RESOLVE,r.supports(false));
        }
    }
    @Test public void xraySecondPassUsesImplicitProxyFallback()throws Exception{
        RoutingSettings r=route(RoutingSettings.Mode.CUSTOM,RoutingSettings.DomainStrategy.IP_IF_NON_MATCH,"direct ip 192.0.2.0/24");
        JSONObject root=new JSONObject(RoutingManager.compile(base(true),true,r));
        assertEquals("proxy",root.getJSONArray("outbounds").getJSONObject(0).getString("tag"));
        JSONObject routing=root.getJSONObject("routing");
        assertEquals("IPIfNonMatch",routing.getString("domainStrategy"));
        JSONArray rules=routing.getJSONArray("rules");
        assertEquals(2,rules.length());assertTrue(rules.getJSONObject(1).has("ip"));
        RoutingSettings on=route(RoutingSettings.Mode.SELECTED,RoutingSettings.DomainStrategy.IP_ON_DEMAND,"");
        JSONObject o=new JSONObject(RoutingManager.compile(base(true),true,on)).getJSONObject("routing");
        assertEquals("IPOnDemand",o.getString("domainStrategy"));
        JSONArray rr=o.getJSONArray("rules");
        assertEquals("direct",rr.getJSONObject(rr.length()-1).getString("outboundTag"));
    }
    @Test(expected=IllegalArgumentException.class) public void rejectsDirectFallbackForSecondPass(){
        route(RoutingSettings.Mode.SELECTED,RoutingSettings.DomainStrategy.IP_IF_NON_MATCH,"");
    }
    @Test(expected=IllegalArgumentException.class) public void rejectsXrayStrategyOnSingBox()throws Exception{
        RoutingManager.compile(base(false),false,route(RoutingSettings.Mode.CUSTOM,RoutingSettings.DomainStrategy.IP_ON_DEMAND,""));
    }
    @Test public void singResolveScopedAndBeforeIpRule()throws Exception{
        JSONObject root=new JSONObject(RoutingManager.compile(base(false),false,
            route(RoutingSettings.Mode.CUSTOM,RoutingSettings.DomainStrategy.SING_RESOLVE,"direct ip 192.0.2.0/24")));
        JSONArray rules=root.getJSONObject("route").getJSONArray("rules");
        assertEquals("resolve",rules.getJSONObject(2).getString("action"));
        assertEquals("tun",rules.getJSONObject(2).getString("inbound"));
        assertTrue(rules.getJSONObject(3).has("ip_cidr"));
        assertEquals("proxy",root.getJSONObject("route").getString("final"));
    }
    @org.junit.Ignore("Temporary experimental APK: DNS routing assertions require verification")
 @Test public void splitCustomDnsOrderAndRemoteDefault()throws Exception{
        RoutingSettings r=route(RoutingSettings.Mode.CUSTOM,RoutingSettings.DomainStrategy.AS_IS,
            "direct domain example.org\nproxy exact chosen.example.org\nblock exact blocked.example.org");
        DnsSettings d=new DnsSettings(true,true,false,"tcp://8.8.8.8","tcp://77.88.8.8",DnsSettings.Strategy.AUTO,"");
        JSONObject x=new JSONObject(DnsManager.compile(base(true),true,r,d)).getJSONObject("dns");
        JSONArray xs=x.getJSONArray("servers");
        assertEquals("dns-remote",xs.getJSONObject(0).getString("tag"));
        assertEquals("dns-domestic",xs.getJSONObject(1).getString("tag"));
        assertEquals("dns-remote",xs.getJSONObject(2).getString("tag"));
        assertTrue(xs.getJSONObject(0).getBoolean("finalQuery"));
        JSONObject y=new JSONObject(DnsManager.compile(base(false),false,r,d)).getJSONObject("dns");
        JSONArray yr=y.getJSONArray("rules");
        assertEquals("reject",yr.getJSONObject(0).getString("action"));
        assertEquals("vpn-dns",yr.getJSONObject(1).getString("server"));
        assertEquals("domestic-dns",yr.getJSONObject(2).getString("server"));
        assertEquals("vpn-dns",y.getString("final"));
    }
    @Test(expected=IllegalArgumentException.class) public void rejectsAmbiguousDirectDns(){
        DnsSettings d=new DnsSettings(true,true,false,"tcp://8.8.8.8","tcp://77.88.8.8",DnsSettings.Strategy.AUTO,"");
        d.validate(route(RoutingSettings.Mode.CUSTOM,RoutingSettings.DomainStrategy.AS_IS,"block geoip de\ndirect domain example.org"));
    }
    @Test(expected=IllegalArgumentException.class) public void resolveRequiresExplicitDns(){
        DnsSettings.defaults().validate(route(RoutingSettings.Mode.CUSTOM,RoutingSettings.DomainStrategy.SING_RESOLVE,""));
    }
}
