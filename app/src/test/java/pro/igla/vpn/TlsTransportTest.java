package pro.igla.vpn;
import org.json.*;
import org.junit.Test;
import static org.junit.Assert.*;
public class TlsTransportTest {
    private static ConnectionSettings flags(boolean f,boolean n){
        return new ConnectionSettings(1500,18,false,false,60,15,false,false,f,n,ConnectionSettings.IpMode.DUAL,true);
    }
    private static JSONObject out(String raw,boolean x,ConnectionSettings s)throws Exception{
        Profile p=Profile.parse(raw);
        return new JSONObject(ConnectionSettings.compileOutbound(x?XrayConfig.create(p):SingBoxConfig.create(p),x,s)).getJSONArray("outbounds").getJSONObject(0);
    }
    private static void reject(String raw,boolean x,ConnectionSettings s)throws Exception{
        try{out(raw,x,s);fail("unsupported combination");}catch(XrayConfig.InvalidProfile expected){}
    }
    @Test public void fragmentPreservesTlsVerificationAndUtls()throws Exception{
        String trojan="trojan://qa@example.org:443?security=tls&sni=example.org";
        JSONObject xr=out(trojan,true,flags(true,false)).getJSONObject("streamSettings");
        assertEquals("tls",xr.getString("security"));
        assertEquals("tlshello",xr.getJSONObject("finalmask").getJSONArray("tcp").getJSONObject(0).getJSONObject("settings").getString("packets"));
        for(String fp:new String[]{"","&fp=chrome"}){
            JSONObject tls=out(trojan+fp,false,flags(true,false)).getJSONObject("tls");
            assertTrue(tls.getBoolean("record_fragment"));assertFalse(tls.getBoolean("insecure"));
            assertEquals("example.org",tls.getString("server_name"));
            if(!fp.isEmpty())assertEquals("chrome",tls.getJSONObject("utls").getString("fingerprint"));
        }
    }
    @Test public void fragmentRejectsNonTlsAndReality()throws Exception{
        String v="vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@192.0.2.1:443?";
        for(boolean x:new boolean[]{true,false}){
            reject(v+"security=none",x,flags(true,false));
            reject(v+"security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd",x,flags(true,false));
            reject("hy2://qa@192.0.2.1:443?sni=example.org",x,flags(true,false));
        }
        reject("trojan://qa@192.0.2.1:443",false,flags(true,false));
    }
    @Test public void udpNoiseIsSeparateAndOptIn()throws Exception{
        String hy="hy2://qa@192.0.2.1:443?sni=example.org";
        JSONObject mask=out(hy,true,flags(false,true)).getJSONObject("streamSettings").getJSONObject("finalmask");
        assertFalse(mask.has("tcp"));assertEquals("noise",mask.getJSONArray("udp").getJSONObject(0).getString("type"));
        assertFalse(out(hy,true,flags(false,false)).getJSONObject("streamSettings").has("finalmask"));
        reject(hy,false,flags(false,true));
        reject("trojan://qa@example.org:443?security=tls&sni=example.org",true,flags(false,true));
        try{flags(true,true);fail("incompatible flags");}catch(IllegalArgumentException expected){}
        assertTrue(ConnectionSettings.deserialize(flags(false,true).serialize()).noise);
    }
}
