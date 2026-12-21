package pro.igla.vpn;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import static org.junit.Assert.*;

public class ByeDpiConnectionModeTest {
    private static String xray(String protocol,String network,String flow)throws Exception {
        JSONObject settings=new JSONObject().put("address","203.0.113.10").put("port",443);
        if(!flow.isEmpty())settings.put("flow",flow);
        return root(new JSONObject().put("tag","proxy").put("protocol",protocol).put("settings",settings)
            .put("streamSettings",new JSONObject().put("network",network)));
    }
    private static String sing(String protocol,String transport)throws Exception {
        JSONObject out=new JSONObject().put("tag","proxy").put("type",protocol)
            .put("server","203.0.113.10").put("server_port",443);
        if(!transport.isEmpty())out.put("transport",new JSONObject().put("type",transport));
        return root(out);
    }
    private static String root(JSONObject out)throws Exception {
        return new JSONObject().put("outbounds",new JSONArray().put(out)).toString();
    }
    @Test public void tcpTransportsAndVisionAreEligible()throws Exception {
        for(String transport:new String[]{"tcp","raw","ws","grpc","httpupgrade","xhttp"})
            assertNull(ChainSettings.byeDpiUnsupported(xray("vless",transport,""),true));
        assertNull(ChainSettings.byeDpiUnsupported(xray("vless","tcp","xtls-rprx-vision"),true));
        assertNull(ChainSettings.byeDpiUnsupported(xray("vmess","ws",""),true));
        for(String transport:new String[]{"","ws","grpc","httpupgrade","http"})
            assertNull(ChainSettings.byeDpiUnsupported(sing("trojan",transport),false));
    }
    @Test public void nonTcpCarriersAreNotEligible()throws Exception {
        for(String protocol:new String[]{"hysteria","wireguard"})
            assertNotNull(ChainSettings.byeDpiUnsupported(xray(protocol,"tcp",""),true));
        assertNull(ChainSettings.byeDpiUnsupported(xray("shadowsocks","tcp",""),true));
        assertNull(ChainSettings.byeDpiUnsupported(sing("shadowsocks",""),false));
        assertNotNull(ChainSettings.byeDpiUnsupported(xray("vless","kcp",""),true));
        assertNotNull(ChainSettings.byeDpiUnsupported(sing("tuic",""),false));
        assertNotNull(ChainSettings.byeDpiUnsupported(sing("vless","quic"),false));
        JSONObject config=new JSONObject(xray("vless","xhttp",""));
        config.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings")
            .put("tlsSettings",new JSONObject().put("alpn",new JSONArray().put("h3")));
        assertNotNull(ChainSettings.byeDpiUnsupported(config.toString(),true));
    }
    @Test public void chainPreservesTransportAndFlow()throws Exception {
        String entry=root(new JSONObject().put("tag","proxy").put("protocol","socks")
            .put("settings",new JSONObject().put("address","127.0.0.1").put("port",12345)));
        JSONObject exit=new JSONObject(ChainSettings.compileByeDpi(
            xray("vless","tcp","xtls-rprx-vision"),entry,true)).getJSONArray("outbounds").getJSONObject(0);
        assertEquals("xtls-rprx-vision",exit.getJSONObject("settings").getString("flow"));
        assertEquals(ChainSettings.ENTRY,exit.getJSONObject("streamSettings").getJSONObject("sockopt").getString("dialerProxy"));
        try{ChainSettings.compile(xray("vless","ws",""),entry,true);fail("Ordinary chain must retain its original restriction");}
        catch(XrayConfig.InvalidProfile expected){}
    }
}
