package pro.igla.vpn;

import org.json.JSONObject;
import org.junit.Test;
import static org.junit.Assert.*;

public class TransportCompatibilityTest {
    private static final String ID="c05badbe-df6d-4bd9-841d-71bbf05db5ad";
    private static final String V="vless://"+ID+"@example.org:443?";
    private static JSONObject x(String raw) throws Exception {
        return new JSONObject(XrayConfig.create(Profile.parse(raw))).getJSONArray("outbounds").getJSONObject(0);
    }
    private static JSONObject s(String raw) throws Exception {
        return new JSONObject(SingBoxConfig.create(Profile.parse(raw))).getJSONArray("outbounds").getJSONObject(0);
    }
    private static void reject(String raw,boolean xray) throws Exception {
        try {if(xray)x(raw);else s(raw);fail("Unexpected compatibility");}
        catch(XrayConfig.InvalidProfile expected){assertFalse(expected.getMessage().contains("test-secret"));}
    }
    @Test public void xhttpAliasesAndPadding() throws Exception {
        JSONObject transport=x(V+"network=splithttp&security=tls&mode=stream-up&xPaddingBytes=100-500")
            .getJSONObject("streamSettings");
        assertEquals("xhttp",transport.getString("network"));
        assertEquals("100-500",transport.getJSONObject("xhttpSettings").getString("xPaddingBytes"));
        assertEquals("stream-up",transport.getJSONObject("xhttpSettings").getString("mode"));
        reject(V+"network=splithttp&security=tls",false);
    }
    @Test public void xhttpDoesNotSilentlyDropOptions() throws Exception {
        reject(V+"type=xhttp&mode=invalid",true);
        reject(V+"type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%7D%7D",true);
        reject(V+"type=xhttp&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A1%2C%22maxConnections%22%3A2%7D%7D",true);
        reject(V+"type=xhttp&xPaddingBytes=10&extra=%7B%22xPaddingBytes%22%3A20%7D",true);
    }
    @Test public void xhttpNullExtraAndDoubleEncodedPath() throws Exception {
        JSONObject config=x(V+"type=xhttp&security=tls&extra=null&mode=auto&path=%252Fapi%252Fv1%252Fupload")
            .getJSONObject("streamSettings").getJSONObject("xhttpSettings");
        assertEquals("/api/v1/upload",config.getString("path"));
        assertEquals("auto",config.getString("mode"));
        JSONObject escaped=x(V+"type=xhttp&path=%2Fapi%2Fa%252Fb")
            .getJSONObject("streamSettings").getJSONObject("xhttpSettings");
        assertEquals("/api/a%2Fb",escaped.getString("path"));
    }
    @Test public void xhttpFullExporterDefaultsAndConcurrency() throws Exception {
        JSONObject extra=new JSONObject()
            .put("host","").put("path","").put("mode","")
            .put("headers",JSONObject.NULL).put("downloadSettings",JSONObject.NULL).put("extra",JSONObject.NULL)
            .put("xPaddingBytes","100-1000").put("xPaddingObfsMode",false)
            .put("xPaddingKey","").put("xPaddingHeader","").put("xPaddingPlacement","").put("xPaddingMethod","")
            .put("uplinkHTTPMethod","").put("sessionIDPlacement","").put("sessionIDKey","")
            .put("sessionIDTable","").put("sessionIDLength","0").put("seqPlacement","").put("seqKey","")
            .put("uplinkDataPlacement","").put("uplinkDataKey","").put("uplinkChunkSize","0")
            .put("noGRPCHeader",false).put("noSSEHeader",false).put("scMaxEachPostBytes","1000000")
            .put("scMinPostsIntervalMs","30").put("scMaxBufferedPosts",0).put("scStreamUpServerSecs","0")
            .put("serverMaxHeaderBytes",0)
            .put("xmux",new JSONObject().put("maxConcurrency","16-32").put("maxConnections","0")
                .put("cMaxReuseTimes","64-128").put("hMaxRequestTimes","0").put("hMaxReusableSecs","0").put("hKeepAlivePeriod",0));
        JSONObject config=x(V+"type=xhttp&security=tls&host=example.org&mode=auto&path=%2Fapi%2Fv1%2Fupload&extra="
                +java.net.URLEncoder.encode(extra.toString(),"UTF-8"))
            .getJSONObject("streamSettings").getJSONObject("xhttpSettings");
        assertEquals("/api/v1/upload",config.getString("path"));
        assertEquals("example.org",config.getString("host"));
        assertEquals("100-1000",config.getString("xPaddingBytes"));
        assertFalse(config.has("headers"));
        assertFalse(config.has("downloadSettings"));
        assertEquals("16-32",config.getJSONObject("xmux").getString("maxConcurrency"));
        assertEquals("64-128",config.getJSONObject("xmux").getString("cMaxReuseTimes"));
        assertEquals("0",config.getJSONObject("xmux").getString("maxConnections"));
    }
    @Test public void quicAliasesAndPortRanges() throws Exception {
        JSONObject h=s("hy2://test-secret@example.org:443?upMbps=20&downMbps=80&mport=443,5000-5002&hop_interval=30s");
        assertEquals(20,h.getInt("up_mbps"));assertEquals(80,h.getInt("down_mbps"));
        assertEquals("443:443",h.getJSONArray("server_ports").getString(0));
        assertEquals("5000:5002",h.getJSONArray("server_ports").getString(1));
        assertEquals("30s",h.getString("hop_interval"));
        reject("hy2://test-secret@example.org:443?upMbps=20",true);
        reject("hy2://test-secret@example.org:443?upMbps=-1",false);
        JSONObject t=s("tuic://"+ID+":test-secret@example.org:443?congestionControl=bbr&udpRelayMode=native");
        assertEquals("bbr",t.getString("congestion_control"));assertEquals("native",t.getString("udp_relay_mode"));
        reject("tuic://"+ID+":test-secret@example.org:443?udpRelayMode=unknown",false);
    }
    @Test public void incompatibleSecurityFailsClosed() throws Exception {
        for(boolean xr:new boolean[]{true,false}){
            reject(V+"security=tls&insecure=1",xr);
            reject(V+"security=tls&allowInsecure=true",xr);
            reject(V+"security=none&pbk=test-secret",xr);
            reject(V+"security=tls&sni=example.org&serverName=other.example",xr);
            reject("hy2://test-secret@example.org:443?security=none",xr);
        }
        reject(V+"security=none&pcs=test-secret",false);
        reject(V+"security=tls&pin=test-secret",true);
    }
    @Test public void ordinaryTrojanAndRealityRemainCompatible() throws Exception {
        String trojan="trojan://test-secret@example.org:443?serverName=example.org&allowInsecure=0";
        assertEquals("tls",x(trojan).getJSONObject("streamSettings").getString("security"));
        assertTrue(s(trojan).getJSONObject("tls").getBoolean("enabled"));
        String reality=V+"security=reality&publicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&shortId=abcd&serverName=example.org";
        assertEquals("abcd",x(reality).getJSONObject("streamSettings").getJSONObject("realitySettings").getString("shortId"));
        assertEquals("abcd",s(reality).getJSONObject("tls").getJSONObject("reality").getString("short_id"));
    }
}
