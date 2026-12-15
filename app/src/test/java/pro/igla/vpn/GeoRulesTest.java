package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.*;
public class GeoRulesTest {
    @Test public void validatedGeoCategoriesAndRuleOrder() throws Exception {
        RoutingSettings s=new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,
            Collections.emptyList(),Collections.emptyList(),
            RoutingSettings.parseRules("direct geoip DE\nproxy geosite youtube\nblock geosite category-ads-all"),false,Collections.emptyList());
        assertEquals(RoutingSettings.Action.BLOCK,s.effectiveRules().get(0).action);
        assertEquals("de",s.effectiveRules().get(2).value);
        assertTrue(GeoStore.needed(s));
        assertEquals(s.ruleText(),RoutingSettings.deserialize(s.serialize()).ruleText());
        assertFalse(GeoStore.needed(RoutingSettings.defaults()));
    }
    @Test(expected=IllegalArgumentException.class) public void rejectsExternalPath(){
        RoutingSettings.parseRules("proxy geosite ext:../../foo:bar");
    }
    @Test(expected=IllegalArgumentException.class) public void missingSnapshotFailsClosed() throws Exception {
        RoutingSettings s=new RoutingSettings(RoutingSettings.Mode.CUSTOM,RoutingSettings.Apps.ALL,
            Collections.emptyList(),Collections.emptyList(),RoutingSettings.parseRules("block geosite youtube"),false,Collections.emptyList());
        RoutingManager.compile("{}",true,s);
    }
}
