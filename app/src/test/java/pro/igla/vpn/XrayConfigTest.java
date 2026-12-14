package pro.igla.vpn;

import org.json.JSONObject;
import org.junit.Test;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import static org.junit.Assert.*;

public class XrayConfigTest {
    private static final String ID = "c05badbe-df6d-4bd9-841d-71bbf05db5ad";
    private static final String KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    private static final String REALITY = "vless://" + ID + "@example.org:443?security=reality"
            + "&sni=example.net&fp=chrome&sid=deadbeef&pbk=" + KEY + "&flow=xtls-rprx-vision#Test%201";
    private static final String TROJAN = "trojan://p%40ss%2B%3Aword@[2001:db8::1]:443"
            + "?type=ws&host=example.org&path=%2Fws%3Fed%3D2048&alpn=http%2F1.1#Test%202";

    private static String encode(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static JSONObject outbound(String raw) throws Exception {
        String config = XrayConfig.create(Profile.parse(raw));
        JSONObject root = new JSONObject(config);
        assertEquals(1, root.getJSONArray("inbounds").length());
        JSONObject tun = root.getJSONArray("inbounds").getJSONObject(0);
        assertEquals("tun", tun.getString("protocol"));
        assertEquals(XrayConfig.MTU, tun.getJSONObject("settings").getInt("mtu"));
        org.json.JSONArray outbounds = root.getJSONArray("outbounds");
        assertEquals("proxy", outbounds.getJSONObject(0).getString("tag"));
        boolean tunneledDns = java.util.Arrays.asList("ss","vless").contains(Profile.parse(raw).protocol);
        assertEquals(tunneledDns ? 2 : 1, outbounds.length());
        if (tunneledDns) {
            JSONObject dnsOutbound = outbounds.getJSONObject(1);
            assertEquals("dns", dnsOutbound.getString("protocol"));
            assertEquals("vpn-dns", dnsOutbound.getString("tag"));
            org.json.JSONArray servers = root.getJSONObject("dns").getJSONArray("servers");
            assertEquals(2, servers.length());
            assertEquals("https://1.1.1.1/dns-query", servers.getString(0));
            assertEquals("https://1.0.0.1/dns-query", servers.getString(1));
            org.json.JSONArray rules = root.getJSONObject("routing").getJSONArray("rules");
            assertEquals(1, rules.length());
            JSONObject rule = rules.getJSONObject(0);
            assertEquals("field", rule.getString("type"));
            assertEquals(1, rule.getJSONArray("inboundTag").length());
            assertEquals("tun", rule.getJSONArray("inboundTag").getString(0));
            assertEquals(2, rule.getJSONArray("ip").length());
            assertEquals("1.1.1.1", rule.getJSONArray("ip").getString(0));
            assertEquals("1.0.0.1", rule.getJSONArray("ip").getString(1));
            assertEquals(53, rule.getInt("port"));
            assertEquals("vpn-dns", rule.getString("outboundTag"));
        }
        // Optional validation against the same Xray-core revision as the Android AAR.
        String binary = System.getenv("XRAY_BIN");
        if (binary != null) {
            Process xray = new ProcessBuilder(binary, "run", "-test", "-config", "stdin:")
                    .redirectErrorStream(true).start();
            try (java.io.OutputStream input = xray.getOutputStream()) {
                input.write(config.getBytes(StandardCharsets.UTF_8));
            }
            assertTrue(xray.waitFor(15, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(new String(xray.getInputStream().readAllBytes(), StandardCharsets.UTF_8), 0, xray.exitValue());
        }
        return root.getJSONArray("outbounds").getJSONObject(0);
    }

    @Test public void subscriptionOrderAndSelection() throws Exception {
        List<Profile> profiles = Subscription.decode("\uFEFF" + encode(REALITY + "\r\ninvalid\n" + TROJAN));
        assertEquals(2, profiles.size());
        assertEquals("VLESS  ·  Test 1", XrayConfig.label(profiles.get(0)));
        assertFalse(XrayConfig.label(profiles.get(1)).contains("word"));
        JSONObject selected = outbound(profiles.get(1).raw);
        assertFalse(selected.toString().contains(ID));
        assertEquals("trojan", selected.getString("protocol"));
        JSONObject settings = selected.getJSONObject("settings");
        assertEquals("2001:db8::1", settings.getString("address"));
        assertEquals("p@ss+:word", settings.getString("password"));
        JSONObject stream = selected.getJSONObject("streamSettings");
        assertEquals("tls", stream.getString("security"));
        assertEquals("/ws?ed=2048", stream.getJSONObject("wsSettings").getString("path"));
    }

    @Test public void reality() throws Exception {
        JSONObject out = outbound(REALITY);
        assertEquals(ID, out.getJSONObject("settings").getString("id"));
        assertEquals("xtls-rprx-vision", out.getJSONObject("settings").getString("flow"));
        JSONObject settings = out.getJSONObject("streamSettings").getJSONObject("realitySettings");
        assertEquals("example.net", settings.getString("serverName"));
        assertEquals(KEY, settings.getString("password"));
        assertEquals("deadbeef", settings.getString("shortId"));
    }

    @Test public void vmessGrpc() throws Exception {
        String vm = "vmess://" + encode("{\"add\":\"example.org\",\"port\":\"443\",\"id\":\"" + ID
                + "\",\"ps\":\"Test\",\"net\":\"grpc\",\"path\":\"service\",\"tls\":\"tls\"}");
        assertEquals("VMESS  ·  Test", XrayConfig.label(Profile.parse(vm)));
        assertEquals("service", outbound(vm).getJSONObject("streamSettings")
                .getJSONObject("grpcSettings").getString("serviceName"));
    }

    @Test public void shadowsocksFormats() throws Exception {
        String auth = "aes-256-gcm:pass:word";
        String host = "@example.org:8443";
        for (String raw : new String[]{encode(auth) + host, encode(auth + host)}) {
            JSONObject out = outbound("ss://" + raw);
            assertEquals("shadowsocks", out.getString("protocol"));
            assertEquals("pass:word", out.getJSONObject("settings").getString("password"));
        }
    }

    @Test public void shadowsocksProbeDoesNotAddTunnelDns() throws Exception {
        Profile profile = Profile.parse("ss://" + encode("aes-256-gcm:pass:word") + "@example.org:8443");
        JSONObject root = new JSONObject(XrayConfig.createProbe(profile));
        assertEquals(1, root.getJSONArray("outbounds").length());
        JSONObject out = root.getJSONArray("outbounds").getJSONObject(0);
        assertEquals("proxy", out.getString("tag"));
        assertEquals("shadowsocks", out.getString("protocol"));
        assertEquals("pass:word", out.getJSONObject("settings").getString("password"));
        assertFalse(root.has("dns"));
        assertFalse(root.has("routing"));
    }

    @Test public void otherProtocols() throws Exception {
        assertEquals("auth", outbound("hy2://auth@example.org:443?sni=test.example.org")
                .getJSONObject("streamSettings").getJSONObject("hysteriaSettings").getString("auth"));
        assertEquals("login", outbound("socks://login:pass@example.org:1080")
                .getJSONObject("settings").getString("user"));
        assertEquals("wireguard", outbound("wireguard://" + KEY + "%3D@example.org:51820?publickey="
                + KEY + "%3D&address=10.0.0.1%2F32&reserved=1,2,3").getString("protocol"));
        assertEquals("xhttp", outbound("vless://" + ID + "@example.org:443?type=xhttp&security=tls&path=%2Fa")
                .getJSONObject("streamSettings").getString("network"));
    }

    @Test public void invalidConfigDoesNotExposeSecrets() throws Exception {
        for (String raw : new String[]{"vless://secret@example.org:80?security=reality",
                "vmess://secret", "ss://secret", "trojan://secret@example.org:443?type=unknown"}) {
            try {
                XrayConfig.create(Profile.parse(raw));
                fail("Invalid profile accepted");
            } catch (XrayConfig.InvalidProfile expected) {
                assertFalse(expected.getMessage().contains("secret"));
            }
        }
    }

    @Test(expected = java.io.IOException.class) public void insecureSubscription() throws Exception {
        Subscription.fetch("http://example.org");
    }

    @Test(expected = IllegalArgumentException.class) public void htmlIsNotSubscription() {
        Subscription.decode("<html>error</html>");
    }

    @Test public void rawSSKeyAndUnicodeName() throws Exception {
        String raw = "ss://aes-256-gcm:a/b+c==@example.org:443#⚡ Сервер | 50% #2";
        Profile p = Profile.parse(raw);
        assertEquals("SS  ·  ⚡ Сервер | 50% #2", XrayConfig.label(p));
        assertEquals(p.raw, Profile.parse(p.raw).raw);
        assertEquals("a/b+c==", outbound(raw).getJSONObject("settings").getString("password"));
        String legacy = "ss://" + encode("aes-256-gcm:a/b@c#d@example.org:443");
        assertEquals("a/b@c#d", outbound(legacy).getJSONObject("settings").getString("password"));
    }

    @Test public void vmessUrlSafeWithEmptyDefaults() throws Exception {
        String raw = "vmess://" + encode("{\"add\":\"example.org\",\"port\":443,\"id\":\"" + ID
                + "\",\"type\":\"auto\",\"net\":\"\",\"scy\":\"\"}").replace('+','-').replace('/','_') + "#Test node";
        JSONObject vm = outbound(raw);
        assertEquals("tcp", vm.getJSONObject("streamSettings").getString("network"));
        assertEquals("auto", vm.getJSONObject("settings").getString("security"));
    }

    @Test public void vlessAliasesAndWhitelistedExtra() throws Exception {
        String raw = "vless://" + ID + "@example.org:443?network=splithttp&security=reality"
                + "&serverName=example.net&publicKey=" + KEY + "&shortId=abcd"
                + "&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%2C%22routing%22%3A%7B%7D%7D";
        JSONObject stream = outbound(raw).getJSONObject("streamSettings");
        assertEquals("abcd", stream.getJSONObject("realitySettings").getString("shortId"));
        assertEquals("100-500", stream.getJSONObject("xhttpSettings").getString("xPaddingBytes"));
        assertFalse(stream.has("routing"));
    }
}
