package pro.igla.vpn;

import org.junit.Test;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import static org.junit.Assert.*;

public class SubscriptionRegressionTest {
    private static final String V = "vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@example.org:443";
    private static final String T = "trojan://test-only@example.org:443";
    private static final String H = "hysteria2://test-only@example.org:443";
    @Test public void mixedClipboardTextPreservesOrder() {
        List<Profile> list = Subscription.decode("\uFEFF" + V + "#One\r\n\r\ninvalid\n" + T + "#Two\n" + H + "#Three");
        assertEquals(3, list.size());
        assertEquals("vless", list.get(0).protocol);
        assertEquals("trojan", list.get(1).protocol);
        assertEquals("hysteria2", list.get(2).protocol);
    }
    @Test public void standardAndUrlSafeBase64() {
        String text = V + "\n" + H + "#Тест";
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        for (String encoded : new String[]{Base64.getEncoder().encodeToString(bytes),
                Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)}) {
            assertEquals(2, Subscription.decode(encoded).size());
        }
    }
    @Test public void imports4380ProfilesWithoutTruncation() {
        StringBuilder input = new StringBuilder();
        for (int i = 0; i < 4380; i++) input.append(V).append("#Node-").append(i).append('\n');
        List<Profile> list = Subscription.decode(input.toString());
        assertEquals(4380, list.size());
        assertTrue(list.get(4379).raw.endsWith("#Node-4379"));
    }
    @Test public void invalidPortsDoNotHideValidNeighbors() {
        List<Profile> list = Subscription.decode(T + "\ntrojan://dummy@example.org:65536\n" + H);
        assertEquals(2, list.size());
        assertEquals("hysteria2", list.get(1).protocol);
    }
    @Test public void jsonNotSilentlyAcceptedOnBaseline() {
        try {
            Subscription.decode("{\"outbounds\":[]}");
            fail("0.6 must report unsupported JSON");
        } catch (IllegalArgumentException expected) {
            assertEquals("JSON subscription not supported yet", expected.getMessage());
        }
    }
    @Test public void hy2AliasRecognized() {
        assertEquals("hy2", Profile.parse("hy2://test-only@example.org:443").protocol);
    }
    @Test public void normalizedNamesRoundTrip() {
        Profile p = Profile.parse(T + "#Тест | 50% #2");
        assertEquals(p.raw, Profile.parse(p.raw).raw);
        assertEquals("Тест | 50% #2", java.net.URI.create(p.raw).getFragment());
    }
    @Test public void cancelBeforeProbeDoesNotCallNetwork() {
        Checks.Result result = Checks.run(url -> { fail("Cancelled check must not run"); return 0; }, () -> true);
        assertEquals(-1, result.ms);
    }
    @Test public void negativeDelayIsNotSuccess() {
        Checks.Result result = Checks.run(url -> -1, () -> false);
        assertEquals(-1, result.ms);
        assertFalse(result.errors.isEmpty());
    }
}
