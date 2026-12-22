package pro.igla.vpn;
import org.json.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class SingBoxConfigTest {
    private static final String ID="bf000d23-0752-40b4-affe-68f7707a9661";
    static JSONObject root(String s) throws Exception {return new JSONObject(SingBoxConfig.create(Profile.parse(s)));}
    static JSONObject out(String s) throws Exception {return root(s).getJSONArray("outbounds").getJSONObject(0);}
    @Test public void vlessRealityAndDomainBootstrap() throws Exception {
        JSONObject r=root("vless://"+ID+"@example.org:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01&sni=example.com&flow=xtls-rprx-vision&fp=chrome");
        JSONObject o=r.getJSONArray("outbounds").getJSONObject(0);
        assertEquals("vless",o.getString("type")); assertEquals(ID,o.getString("uuid"));
        assertEquals("bootstrap",o.getString("domain_resolver"));
        assertEquals("example.com",o.getJSONObject("tls").getString("server_name"));
        assertTrue(o.getJSONObject("tls").getJSONObject("reality").getBoolean("enabled"));
        assertEquals("proxy",r.getJSONObject("route").getString("final"));
        assertEquals("vpn-dns",r.getJSONObject("dns").getString("final"));
    }
    @Test public void vlessUnsafeFingerprintAndEmbeddedEarlyData() throws Exception {
        JSONObject o=out("vless://"+ID+"@192.0.2.1:443?security=tls&type=ws&path=%2F%3Fed%3D2560&host=example.org&packetEncoding=xudp&alpn=http%2F1.1&sni=example.org&fp=unsafe");
        assertFalse(o.getJSONObject("tls").getJSONObject("utls").getBoolean("enabled"));
        assertEquals("xudp",o.getString("packet_encoding"));
        JSONObject ws=o.getJSONObject("transport");
        assertEquals("/",ws.getString("path"));
        assertEquals(2560,ws.getInt("max_early_data"));
        assertEquals("Sec-WebSocket-Protocol",ws.getString("early_data_header_name"));
    }
    @Test public void vmessWebsocket() throws Exception {
        String vm="{\"v\":\"2\",\"add\":\"192.0.2.1\",\"port\":\"443\",\"id\":\""+ID+"\",\"aid\":\"0\",\"net\":\"ws\",\"host\":\"example.com\",\"path\":\"/ws\",\"tls\":\"tls\"}";
        JSONObject o=out("vmess://"+java.util.Base64.getEncoder().encodeToString(vm.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertEquals("ws",o.getJSONObject("transport").getString("type"));
        assertEquals("example.com",o.getJSONObject("transport").getJSONObject("headers").getString("Host"));
    }
    @Test public void trojanGrpcAndSocks() throws Exception {
        JSONObject o=out("trojan://secret@192.0.2.1:443?type=grpc&serviceName=svc&sni=example.com");
        assertEquals("svc",o.getJSONObject("transport").getString("service_name"));
        assertTrue(o.getJSONObject("tls").getBoolean("enabled"));
        assertEquals("5",out("socks://user:pass@192.0.2.1:1080").getString("version"));
    }
    @Test public void ssAndHy2AndTuic() throws Exception {
        assertEquals("shadowsocks",out("ss://aes-256-gcm:secret@example.org:8388").getString("type"));
        JSONObject h=out("hy2://secret@192.0.2.1:443?obfs=salamander&obfs-password=obfssecret&sni=example.com");
        assertEquals("hysteria2",h.getString("type"));
        assertEquals("salamander",h.getJSONObject("obfs").getString("type"));
        assertEquals(ID,out("tuic://"+ID+":secret@192.0.2.1:443?sni=example.com").getString("uuid"));
    }
    @Test public void wireguardIsUserspaceEndpoint() throws Exception {
        JSONObject r=root("wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@192.0.2.1:51820?address=10.10.0.2%2F32&publickey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D");
        assertEquals(0,r.getJSONArray("outbounds").length());
        JSONObject w=r.getJSONArray("endpoints").getJSONObject(0);
        assertFalse(w.getBoolean("system"));
        assertEquals("wireguard",w.getString("type"));
        assertEquals(0,new JSONObject(PreflightConfig.singBox(r.toString())).getJSONArray("inbounds").length());
    }
    @Test public void sshRequiresPinnedHostKey() throws Exception {
        assertEquals("ssh",out("ssh://user:secret@192.0.2.1:22?host_key=ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").getString("type"));
        try {out("ssh://user:secret@192.0.2.1:22");fail("unverified SSH");} catch(XrayConfig.InvalidProfile expected){}
    }
    @Test public void unsupportedTransportAndInsecureRejected() throws Exception {
        for(String s:new String[]{"vless://"+ID+"@192.0.2.1:443?type=xhttp","hy2://secret@192.0.2.1:443?insecure=1"}) {
            try {out(s);fail("unsupported profile");} catch(XrayConfig.InvalidProfile expected){}
        }
    }
}
