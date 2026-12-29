package pro.igla.vpn;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class TransportConstructorV2Test {
    @Test public void retainsLegacyChainAndOrderedReferences() throws Exception {
        ChainSettings old=ChainSettings.deserialize("{\"version\":1,\"enabled\":true,\"entryId\":\"first\"}");
        assertEquals(Collections.singletonList("first"),old.entryIds);
        ChainSettings next=new ChainSettings(true,Arrays.asList("third","second","first"));
        assertEquals(next.entryIds,ChainSettings.deserialize(next.serialize()).entryIds);
    }

    @Test public void multiHopPreflightRetainsAllNodes() throws Exception {
        String exit=SingBoxConfig.create(Profile.parse("socks://192.0.2.1:1080"));
        String first=SingBoxConfig.create(Profile.parse("socks://192.0.2.2:1080"));
        String second=SingBoxConfig.create(Profile.parse("socks://192.0.2.3:1080"));
        String third=SingBoxConfig.create(Profile.parse("socks://192.0.2.4:1080"));
        String compiled=ChainSettings.compileChain(exit,Arrays.asList(first,second,third),false);
        JSONArray out=new JSONObject(PreflightConfig.singBox(compiled)).getJSONArray("outbounds");
        assertEquals(4,out.length());
        assertEquals("chain-entry-3",out.getJSONObject(0).getString("detour"));
        assertFalse(out.getJSONObject(1).has("detour"));
        assertEquals("chain-entry",out.getJSONObject(2).getString("detour"));
        assertEquals("chain-entry-2",out.getJSONObject(3).getString("detour"));
    }

    @Test public void typedProxyListAndSchemes() throws Exception {
        List<Profile> profiles=Subscription.decode("#proxy-type: socks5\n192.0.2.1:1080\n192.0.2.2:1080");
        assertEquals(2,profiles.size());
        assertEquals("socks",profiles.get(0).protocol);
        assertEquals("socks",Profile.parse("socks5://192.0.2.1:1080").protocol);
        String raw=SingBoxConfig.create(Profile.parse("socks4a://192.0.2.1:1080"));
        assertEquals("4a",new JSONObject(raw).getJSONArray("outbounds").getJSONObject(0).getString("version"));
        raw=SingBoxConfig.create(Profile.parse("https://proxy.example.org:443"));
        assertTrue(new JSONObject(raw).getJSONArray("outbounds").getJSONObject(0).getJSONObject("tls").getBoolean("enabled"));
        assertTrue(ServerImportPolicy.isUrl("https://example.org/sub"));
        assertFalse(ServerImportPolicy.isUrl("https://user:pass@proxy.example.org:443"));
        assertEquals("socks4",Subscription.proxyTypeHint("https://example.org/socks4.txt"));
    }

    @Test public void universalS3KeepsProviderSpecificConfiguration() {
        CloudRelay cloud=CloudRelay.parse(RelaySettings.S3,"s3://ACCESS:SECRET@s3.us-east-1.amazonaws.com/bucket/prefix?region=us-east-1");
        assertEquals("us-east-1",cloud.region);
        assertEquals("bucket",cloud.bucket);
        assertTrue(CloudRelay.mode(RelaySettings.YANDEX));
        assertTrue(CloudRelay.mode(RelaySettings.S3));
    }
}
