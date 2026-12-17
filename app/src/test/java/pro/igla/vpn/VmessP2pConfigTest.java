package pro.igla.vpn;

import org.junit.Test;
import org.json.*;
import java.util.Base64;
import java.nio.charset.StandardCharsets;
import static org.junit.Assert.*;

/** VMess/TCP/TLS/AEAD profile shaped like the reported Frankfurt case.
 * All endpoints and credentials are synthetic; never use the live profile in CI.
 * JVM tests check Java configuration, not native UDP or Telegram.
 */
public class VmessP2pConfigTest {
    private static Profile profile() throws Exception {
        JSONObject vm = new JSONObject().put("v","2").put("ps","VMess P2P fixture")
            .put("add","192.0.2.1").put("port","1270")
            .put("id","00000000-0000-4000-8000-000000000001")
            .put("aid","0").put("scy","auto").put("net","tcp")
            .put("host","example.org").put("tls","tls").put("sni","example.org")
            .put("type","none").put("path","").put("alpn","").put("fp","");
        return Profile.parse("vmess://"+Base64.getEncoder().encodeToString(
            vm.toString().getBytes(StandardCharsets.UTF_8))+"?fp=ios");
    }
    private static JSONObject base(boolean xray) throws Exception {
        return new JSONObject(xray?XrayConfig.create(profile()):SingBoxConfig.create(profile()));
    }
    private static JSONObject primary(JSONObject root) throws Exception {
        JSONArray out=root.getJSONArray("outbounds");
        for(int i=0;i<out.length();i++)
            if("proxy".equals(out.getJSONObject(i).optString("tag")))return out.getJSONObject(i);
        throw new AssertionError("primary outbound missing");
    }
    @Test public void sameEndpointAndTls() throws Exception {
        JSONObject x=primary(base(true)), s=primary(base(false));
        JSONObject account=x.getJSONObject("settings");
        assertEquals("vmess",x.getString("protocol"));
        assertEquals("vmess",s.getString("type"));
        assertEquals(account.getString("address"),s.getString("server"));
        assertEquals(account.getInt("port"),s.getInt("server_port"));
        assertEquals(account.getString("id"),s.getString("uuid"));
        assertEquals("auto",account.getString("security"));
        assertEquals("auto",s.getString("security"));
        assertEquals(0,s.getInt("alter_id"));
        JSONObject stream=x.getJSONObject("streamSettings");
        assertEquals("tcp",stream.getString("network"));
        assertEquals("tls",stream.getString("security"));
        assertTrue(s.getJSONObject("tls").getBoolean("enabled"));
        assertFalse(s.getJSONObject("tls").getBoolean("insecure"));
        assertEquals("example.org",stream.getJSONObject("tlsSettings").getString("serverName"));
        assertEquals("example.org",s.getJSONObject("tls").getString("server_name"));
        assertEquals("ios",stream.getJSONObject("tlsSettings").getString("fingerprint"));
        assertEquals("ios",s.getJSONObject("tls").getJSONObject("utls").getString("fingerprint"));
    }
    @Test public void vmessDoesNotUseVisionOverride() throws Exception {
        JSONObject x=base(true);
        assertEquals(x.toString(),CallTransportPolicy.allowVisionUdp443(x.toString()));
    }
    @Test public void baselineHasNoExplicitMuxOrPacketEncoding() throws Exception {
        JSONObject x=primary(base(true)), s=primary(base(false));
        assertFalse(x.has("mux"));
        assertFalse(s.has("multiplex"));
        assertFalse(s.has("packet_encoding"));
        assertFalse(s.has("network")); // sing-box default allows both TCP and UDP
    }
    @Test public void currentMuxOptionDoesNotEnableIndependentXudp() throws Exception {
        ConnectionSettings o=new ConnectionSettings(1500,18,false,false,60,15,false,true);
        JSONObject x=primary(new JSONObject(ConnectionSettings.compileOutbound(base(true).toString(),true,o)));
        JSONObject s=primary(new JSONObject(ConnectionSettings.compileOutbound(base(false).toString(),false,o)));
        assertEquals(-1,x.getJSONObject("mux").getInt("xudpConcurrency"));
        assertEquals("skip",x.getJSONObject("mux").getString("xudpProxyUDP443"));
        assertEquals("smux",s.getJSONObject("multiplex").getString("protocol"));
    }
    @Test public void defaultDnsPathsDiffer() throws Exception {
        assertFalse(base(true).has("dns"));
        JSONObject s=base(false);
        JSONObject server=s.getJSONObject("dns").getJSONArray("servers").getJSONObject(0);
        assertEquals("https",server.getString("type"));
        assertEquals("proxy",server.getString("detour"));
        assertEquals("hijack-dns",s.getJSONObject("route").getJSONArray("rules").getJSONObject(0).getString("action"));
    }
    @Test public void explicitDohRoutesThroughProxyInBothConfigs() throws Exception {
        DnsSettings d=new DnsSettings(true,false,false,"https://1.1.1.1/dns-query","https://1.0.0.1/dns-query",DnsSettings.Strategy.AUTO,"");
        RoutingSettings routing=RoutingSettings.defaults();
        JSONObject x=new JSONObject(DnsManager.compile(base(true).toString(),true,routing,d));
        JSONObject s=new JSONObject(DnsManager.compile(base(false).toString(),false,routing,d));
        assertEquals("proxy",x.getJSONObject("routing").getJSONArray("rules").getJSONObject(0).getString("outboundTag"));
        assertEquals("vpn-dns",x.getJSONObject("routing").getJSONArray("rules").getJSONObject(1).getString("outboundTag"));
        assertEquals("proxy",s.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).getString("detour"));
        assertEquals("https",s.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).getString("type"));
    }
}
