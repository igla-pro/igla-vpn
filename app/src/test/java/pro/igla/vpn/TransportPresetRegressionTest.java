package pro.igla.vpn;

import org.junit.Test;
import org.json.*;
import java.util.*;
import static org.junit.Assert.*;

public class TransportPresetRegressionTest {
    private static final String VLESS="vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@example.org:443?security=tls";
    @Test public void alternateIdentityFillsMissingMetadata() throws Exception {
        SubscriptionMetadata first=new SubscriptionMetadata.Builder(Collections.singletonMap("profile-title",Collections.singletonList("Provider"))).build();
        Map<String,List<String>> headers=new HashMap<>();
        headers.put("profile-title",Collections.singletonList("Other"));
        headers.put("routing",Collections.singletonList("{\"RemoteDNSType\":\"DoH\",\"RemoteDNSDomain\":\"https://8.8.8.8/dns-query\"}"));
        SubscriptionMetadata merged=SubscriptionMetadata.merge(first,new SubscriptionMetadata.Builder(headers).build());
        assertEquals("Provider",merged.values.get("profile-title"));
        assertNotNull(merged.offer);
        assertEquals("https://8.8.8.8:443/dns-query",merged.offer.remote);
    }
    @Test public void echOffRespectsLinkUnlessOverridden() throws Exception {
        Profile p=Profile.parse(VLESS+"&ech=auto#TLS");
        TransportFields fields=new TransportFields();
        fields.values.put("ech","off");
        ConnectionSettings initial=ConnectionSettings.defaults();
        assertEquals(EchOptions.Mode.AUTO,fields.connectionFor(p,initial).echMode);
        fields.override.add("ech");
        assertEquals(EchOptions.Mode.OFF,fields.connectionFor(p,initial).echMode);
        assertFalse(DpiOptions.serverValues(fields.merge(p)).containsKey("ech"));
        fields.echStaticDraft="AAQBAgME";
        assertEquals(fields.echStaticDraft,TransportFields.read(fields.serialize()).echStaticDraft);
    }
    @Test public void ordinaryTlsTrustDoesNotApplyToRealityOrAutomaticRetry() throws Exception {
        Profile p=Profile.parse(VLESS);
        assertTrue(Hy2TlsPolicy.supportsTls(p));
        assertFalse(Hy2TlsPolicy.permitsTrustOffer(p));
        assertFalse(Hy2TlsPolicy.supportsTls(Profile.parse(VLESS.replace("security=tls","security=reality"))));
        String pin="00".repeat(32);
        String base="{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{}}}]}";
        String result=Hy2TlsPolicy.of(Hy2TlsPolicy.XRAY_PIN,pin).apply(base,true);
        assertEquals(pin,new JSONObject(result).getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").getJSONObject("tlsSettings").getString("pinnedPeerCertSha256"));
        try{Hy2TlsPolicy.of(Hy2TlsPolicy.XRAY_PIN,pin).apply(base.replace("\"security\":\"tls\"","\"security\":\"reality\""),true);fail("REALITY must not accept TLS policy");}catch(XrayConfig.InvalidProfile expected){}
    }
}
