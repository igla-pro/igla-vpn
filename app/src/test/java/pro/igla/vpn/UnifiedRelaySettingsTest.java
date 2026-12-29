package pro.igla.vpn;

import org.junit.Test;
import static org.junit.Assert.*;

public class UnifiedRelaySettingsTest {
    private static final String KEY="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String ENDPOINT="https://relay.example.org/v1/relay";
    @Test public void subscriptionDerivesDestinationWithoutPersistingDomain() {
        RelaySettings config=RelaySettings.subscription(RelaySettings.API,ENDPOINT,KEY);
        assertTrue(config.subscriptionAuto());
        assertFalse(config.local());
        RelaySettings bound=config.forSubscriptionTarget("subscription.example.org");
        assertEquals("subscription.example.org",bound.origin);
        assertEquals(443,bound.port);
        assertTrue(bound.dynamicVpn);
        assertFalse(bound.udp);
        assertEquals("",config.origin);
        assertEquals("other.example.org",config.forSubscriptionTarget("other.example.org").origin);
    }
    @Test public void legacyFixedDomainRemainsRestrictedUntilEdited() {
        RelaySettings fixed=new RelaySettings(RelaySettings.API,ENDPOINT,"subscription.example.org",KEY);
        assertSame(fixed,fixed.forSubscriptionTarget("subscription.example.org"));
        try { fixed.forSubscriptionTarget("other.example.org"); fail(); }
        catch(IllegalArgumentException expected) {}
    }
}
