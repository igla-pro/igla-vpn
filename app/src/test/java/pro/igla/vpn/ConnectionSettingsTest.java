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
    @Test(expected=IllegalArgumentException.class) public void rejectSmallMtu(){new ConnectionSettings(1200,18,false);}
    @Test(expected=IllegalArgumentException.class) public void rejectBadTimeout(){new ConnectionSettings(1500,61,false);}
}
