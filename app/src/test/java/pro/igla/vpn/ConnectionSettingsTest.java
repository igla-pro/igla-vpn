package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import static org.junit.Assert.*;
public class ConnectionSettingsTest {
    @Test public void defaultsAndCompile() throws Exception {
        ConnectionSettings value=new ConnectionSettings(1360,45,true);
        ConnectionSettings copy=ConnectionSettings.deserialize(value.serialize());
        assertEquals(1360,copy.mtu);assertEquals(45,copy.probeSeconds);assertTrue(copy.sniff);
        Profile p=Profile.parse("socks://192.0.2.1:1080");
        for(boolean xray:new boolean[]{true,false}){
            String base=xray?XrayConfig.create(p):SingBoxConfig.create(p);
            assertEquals(base,ConnectionSettings.compile(base,xray,ConnectionSettings.defaults()));
            JSONObject j=new JSONObject(ConnectionSettings.compile(base,xray,copy));
            JSONObject tun=j.getJSONArray("inbounds").getJSONObject(0);
            assertEquals(1360,(xray?tun.getJSONObject("settings"):tun).getInt("mtu"));
            if(xray)assertTrue(tun.getJSONObject("sniffing").getBoolean("routeOnly"));
            else assertEquals("sniff",j.getJSONObject("route").getJSONArray("rules").getJSONObject(0).getString("action"));
            assertEquals(j.toString(),new JSONObject(ConnectionSettings.compile(j.toString(),xray,copy)).toString());
        }
    }
    @Test public void outboundSettingsAndMigration() throws Exception {
        ConnectionSettings old=ConnectionSettings.deserialize("{\"version\":1,\"mtu\":1500,\"probeSeconds\":18,\"sniff\":false}");
        assertFalse(old.keepAlive);assertFalse(old.tfo);assertFalse(old.mux);
        ConnectionSettings value=new ConnectionSettings(1360,45,true,true,90,20,true,false);
        ConnectionSettings copy=ConnectionSettings.deserialize(value.serialize());
        assertTrue(copy.keepAlive);assertTrue(copy.tfo);assertEquals(90,copy.keepIdle);assertEquals(20,copy.keepInterval);
        Profile p=Profile.parse("socks://192.0.2.1:1080");
        for(boolean xray:new boolean[]{true,false}){
            String base=xray?XrayConfig.create(p):SingBoxConfig.create(p);
            assertEquals(base,ConnectionSettings.compileOutbound(base,xray,old));
            JSONObject out=new JSONObject(ConnectionSettings.compileOutbound(base,xray,copy)).getJSONArray("outbounds").getJSONObject(0);
            if(xray){
                JSONObject socket=out.getJSONObject("streamSettings").getJSONObject("sockopt");
                assertTrue(socket.getBoolean("tcpFastOpen"));assertEquals(90,socket.getInt("tcpKeepAliveIdle"));assertEquals(20,socket.getInt("tcpKeepAliveInterval"));
            }else{
                assertTrue(out.getBoolean("tcp_fast_open"));assertEquals("90s",out.getString("tcp_keep_alive"));assertEquals("20s",out.getString("tcp_keep_alive_interval"));
            }
        }
    }
    @Test public void muxRequiresCompatibleProtocol() throws Exception {
        ConnectionSettings options=new ConnectionSettings(1500,18,false,false,60,15,false,true);
        Profile vless=Profile.parse("vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@192.0.2.1:443?encryption=none");
        Profile vision=Profile.parse("vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@192.0.2.1:443?encryption=none&flow=xtls-rprx-vision");
        Profile socks=Profile.parse("socks://192.0.2.1:1080");
        for(boolean xray:new boolean[]{true,false}){
            String base=xray?XrayConfig.create(vless):SingBoxConfig.create(vless);
            JSONObject out=new JSONObject(ConnectionSettings.compileOutbound(base,xray,options)).getJSONArray("outbounds").getJSONObject(0);
            assertTrue(out.getJSONObject(xray?"mux":"multiplex").getBoolean("enabled"));
            for(Profile p:new Profile[]{socks,vision}){
                try {ConnectionSettings.compileOutbound(xray?XrayConfig.create(p):SingBoxConfig.create(p),xray,options);fail("unsupported mux");}
                catch(XrayConfig.InvalidProfile expected){}
            }
        }
    }
    @Test public void networkPolicyAndExperimentalTransport() throws Exception {
        ConnectionSettings p=new ConnectionSettings(1500,18,false,false,60,15,false,false,false,false,ConnectionSettings.IpMode.IPV4,false);
        ConnectionSettings restored=ConnectionSettings.deserialize(p.serialize());
        assertEquals(ConnectionSettings.IpMode.IPV4,restored.ipMode);assertFalse(restored.allowUdp);
        try {p.validateDns(DnsSettings.defaults());fail("single stack requires matching DNS");}catch(IllegalArgumentException expected){}
        DnsSettings d=new DnsSettings(true,false,false,"tcp://192.0.2.53:53","tcp://192.0.2.54:53",DnsSettings.Strategy.IPV4,"");
        p.validateDns(d);
        Profile socks=Profile.parse("socks://192.0.2.1:1080");
        Profile tls=Profile.parse("vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@192.0.2.1:443?encryption=none&security=tls&sni=example.org");
        ConnectionSettings fragment=new ConnectionSettings(1500,18,false,false,60,15,false,false,true,false,ConnectionSettings.IpMode.DUAL,true);
        for(boolean xray:new boolean[]{true,false}){
            String base=xray?XrayConfig.create(socks):SingBoxConfig.create(socks);
            String dns=DnsManager.compile(base,xray,RoutingSettings.defaults(),d);
            JSONObject configured=new JSONObject(ConnectionSettings.compile(dns,xray,p));
            JSONArray rules=configured.getJSONObject(xray?"routing":"route").getJSONArray("rules");
            if(xray){
                assertEquals("vpn-dns",rules.getJSONObject(0).getString("outboundTag"));
                assertEquals("::/0",rules.getJSONObject(1).getJSONArray("ip").getString(0));
                assertEquals("udp",rules.getJSONObject(2).getString("network"));
            }else{
                assertEquals("hijack-dns",rules.getJSONObject(0).getString("action"));
                assertEquals(6,rules.getJSONObject(1).getInt("ip_version"));
                assertEquals("udp",rules.getJSONObject(2).getString("network"));
            }
            JSONObject out=new JSONObject(ConnectionSettings.compileOutbound(xray?XrayConfig.create(tls):SingBoxConfig.create(tls),xray,fragment)).getJSONArray("outbounds").getJSONObject(0);
            if(xray)assertEquals("fragment",out.getJSONObject("streamSettings").getJSONObject("finalmask").getJSONArray("tcp").getJSONObject(0).getString("type"));
            else assertTrue(out.getJSONObject("tls").getBoolean("record_fragment"));
            try{ConnectionSettings.compileOutbound(base,xray,fragment);fail("TLS required");}catch(XrayConfig.InvalidProfile expected){}
        }
        ConnectionSettings noise=new ConnectionSettings(1500,18,false,false,60,15,false,false,false,true,ConnectionSettings.IpMode.DUAL,true);
        Profile hy=Profile.parse("hysteria2://test@192.0.2.1:443?sni=example.org");
        JSONObject n=new JSONObject(ConnectionSettings.compileOutbound(XrayConfig.create(hy),true,noise)).getJSONArray("outbounds").getJSONObject(0);
        assertEquals("noise",n.getJSONObject("streamSettings").getJSONObject("finalmask").getJSONArray("udp").getJSONObject(0).getString("type"));
        try{ConnectionSettings.compileOutbound(SingBoxConfig.create(hy),false,noise);fail("sing-box noise unsupported");}catch(XrayConfig.InvalidProfile expected){}
    }
    @Test(expected=IllegalArgumentException.class) public void rejectSmallMtu(){new ConnectionSettings(1200,18,false);}
    @Test(expected=IllegalArgumentException.class) public void rejectBadTimeout(){new ConnectionSettings(1500,61,false);}
    @Test public void scanTunOnlyForInterfacePolicy() {
        assertFalse(ConnectionSettings.defaults().requiresScanTun());
        assertFalse(ConnectionSettings.liveDefaults().requiresScanTun());
        assertTrue(new ConnectionSettings(1360,18,false).requiresScanTun());
        assertTrue(new ConnectionSettings(XrayConfig.MTU,18,true).requiresScanTun());
    }
}
