package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import static org.junit.Assert.*;
public class RoutingManagerTest {
    private RoutingSettings settings(RoutingSettings.Mode mode) {
        return new RoutingSettings(mode,RoutingSettings.Apps.ALL,Arrays.asList("Example.org"),Collections.emptyList(),
          RoutingSettings.parseRules("direct domain example.org\nproxy ip 198.51.100.42\nblock port 25"),true,Arrays.asList("ads.example.org"));
    }
    @Test public void roundTripAndPriority() throws Exception {
        RoutingSettings a=settings(RoutingSettings.Mode.CUSTOM),b=RoutingSettings.deserialize(a.serialize());
        assertEquals(a.ruleText(),b.ruleText()); assertEquals(a.mode,b.mode);
        assertEquals(RoutingSettings.Action.BLOCK,b.effectiveRules().get(0).action);
        assertEquals(RoutingSettings.Action.DIRECT,b.effectiveRules().get(3).action);
        assertEquals("198.51.100.42/32",b.effectiveRules().get(2).value);
    }
    @Test public void compileSelectedAndExcluded() throws Exception {
        Profile p=Profile.parse("socks://192.0.2.1:1080#test");
        for(boolean xray:new boolean[]{true,false}) {
            String base=xray?XrayConfig.create(p):SingBoxConfig.create(p);
            assertEquals(base,RoutingManager.compile(base,xray,RoutingSettings.defaults()));
            for(RoutingSettings.Mode mode:new RoutingSettings.Mode[]{RoutingSettings.Mode.SELECTED,RoutingSettings.Mode.EXCLUDED}) {
                JSONObject root=new JSONObject(RoutingManager.compile(base,xray,settings(mode)));
                JSONArray rules=root.getJSONObject(xray?"routing":"route").getJSONArray("rules");
                JSONObject last=rules.getJSONObject(rules.length()-1);
                assertEquals(mode==RoutingSettings.Mode.SELECTED?"direct":"proxy",last.getString(xray?"outboundTag":"outbound"));
                assertTrue(rules.toString().contains("example.org"));
                assertFalse(new JSONObject(base).toString().contains("\"tag\":\"direct\""));
                try(XrayScanProxy probe=new XrayScanProxy()) {
                    JSONObject live=new JSONObject(probe.configureLive(root.toString(),xray));
                    JSONObject first=live.getJSONObject(xray?"routing":"route").getJSONArray("rules").getJSONObject(0);
                    assertEquals("proxy",first.getString(xray?"outboundTag":"outbound"));
                }
            }
        }
    }
    @Test(expected=IllegalArgumentException.class) public void rejectUrl() {RoutingSettings.normalize(RoutingSettings.Kind.DOMAIN,"https://example.org/path");}
    @Test(expected=IllegalArgumentException.class) public void rejectInvalidIP() {RoutingSettings.normalize(RoutingSettings.Kind.IP,"not-an-ip.com");}
    @Test(expected=IllegalArgumentException.class) public void rejectEmptyInclude() {
        new RoutingSettings(RoutingSettings.Mode.GLOBAL,RoutingSettings.Apps.INCLUDE,Collections.emptyList(),Collections.emptyList(),Collections.emptyList(),false,Collections.emptyList());
    }
}
