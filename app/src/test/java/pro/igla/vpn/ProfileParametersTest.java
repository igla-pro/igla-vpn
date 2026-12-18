package pro.igla.vpn;

import org.junit.Test;
import java.util.List;
import static org.junit.Assert.*;

public class ProfileParametersTest {
    private static final String ID="123e4567-e89b-12d3-a456-426614174000";
    private static String value(List<ProfileParameters.Row> rows,String label){
        for(ProfileParameters.Row row:rows)if(row.label.equals(label))return row.value;
        fail("Missing field: "+label);return null;
    }
    @Test public void actualVlessParametersForBothEngines() throws Exception {
        Profile p=Profile.parse("vless://"+ID+"@example.org:443?security=tls&type=ws&path=%2Fvpn&host=front.example.org&sni=tls.example.org");
        for(boolean xray:new boolean[]{true,false}){
            String compiled=xray?XrayConfig.create(p):SingBoxConfig.create(p);
            List<ProfileParameters.Row> masked=ProfileParameters.rows(compiled,xray,false);
            assertEquals("VLESS",value(masked,"Протокол"));
            assertEquals("example.org",value(masked,"Адрес"));
            assertEquals("443",value(masked,"Порт"));
            assertEquals("••••••••",value(masked,"UUID / ID"));
            assertTrue(masked.stream().anyMatch(r->r.label.endsWith("SNI")&&r.value.equals("tls.example.org")));
            assertTrue(masked.stream().anyMatch(r->r.label.endsWith("Путь")&&r.value.equals("/vpn")));
            assertFalse(masked.stream().anyMatch(r->r.value.contains(ID)));
            assertEquals(ID,value(ProfileParameters.rows(compiled,xray,true),"UUID / ID"));
        }
    }
    @Test public void singBoxWireGuardReadsEndpointAndMasksPrivateKey() throws Exception {
        String key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        Profile p=Profile.parse("wireguard://"+key+"%3D@192.0.2.1:51820?address=10.10.0.2%2F32&publickey="+key+"%3D");
        List<ProfileParameters.Row> rows=ProfileParameters.rows(SingBoxConfig.create(p),false,false);
        assertEquals("WIREGUARD",value(rows,"Протокол"));
        assertEquals("UDP",value(rows,"Транспорт"));
        assertEquals("••••••••",value(rows,"Приватный ключ"));
        assertEquals("192.0.2.1",value(rows,"Участник 1 · Адрес"));
        assertEquals("51820",value(rows,"Участник 1 · Порт"));
    }
    @Test public void unrelatedOutboundNeverDisplayed() throws Exception {
        try{
            ProfileParameters.rows("{\"outbounds\":[{\"tag\":\"direct\",\"type\":\"direct\"}]}",false,false);
            fail("Missing proxy must not be presented as a server");
        }catch(org.json.JSONException expected){}
    }
    @Test public void actualSourceFieldsRemainWhenEngineCannotCompile() throws Exception {
        Profile p=Profile.parse("vless://"+ID+"@example.org:443?security=tls&type=xhttp&path=%2Fa&host=front.example.org&sni=tls.example.org");
        try{SingBoxConfig.create(p);fail("XHTTP is not supported by this sing-box compiler");}
        catch(XrayConfig.InvalidProfile expected){}
        List<ProfileParameters.Row> rows=ProfileParameters.source(p);
        assertEquals("VLESS",value(rows,"Протокол"));
        assertEquals("example.org",value(rows,"Адрес"));
        assertEquals("443",value(rows,"Порт"));
        assertEquals(ID,value(rows,"UUID / ID"));
        assertEquals("xhttp",value(rows,"Транспорт"));
        assertEquals("tls",value(rows,"Защита"));
        assertEquals("/a",value(rows,"Путь"));
        assertEquals("tls.example.org",value(rows,"SNI"));
    }
    @Test public void vmessDecodedFieldsDoNotDependOnEngine() throws Exception {
        String body="{\"add\":\"example.org\",\"port\":\"8443\",\"id\":\""+ID+"\",\"net\":\"ws\",\"type\":\"none\",\"tls\":\"tls\",\"path\":\"/socket\",\"aid\":0}";
        Profile p=Profile.parse("vmess://"+java.util.Base64.getEncoder().encodeToString(body.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        List<ProfileParameters.Row> rows=ProfileParameters.source(p);
        assertEquals("example.org",value(rows,"Адрес"));
        assertEquals("8443",value(rows,"Порт"));
        assertEquals(ID,value(rows,"UUID / ID"));
        assertEquals("ws",value(rows,"Транспорт"));
        assertEquals("none",value(rows,"Тип заголовка"));
        assertEquals("/socket",value(rows,"Путь"));
        assertEquals("0",value(rows,"Alter ID"));
    }
    @Test public void ssEncodedAuthAndIpv6AreDecoded() throws Exception {
        String auth=java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("aes-256-gcm:p+ass:word".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Profile p=Profile.parse("ss://"+auth+"@[2001:db8::1]:8388?plugin=example%2Btest");
        List<ProfileParameters.Row> rows=ProfileParameters.source(p);
        assertEquals("2001:db8::1",value(rows,"Адрес"));
        assertEquals("8388",value(rows,"Порт"));
        assertEquals("aes-256-gcm",value(rows,"Шифрование"));
        assertEquals("p+ass:word",value(rows,"Пароль"));
        assertEquals("example+test",value(rows,"plugin"));
    }
    @Test public void sourceDecodesFullShadowsocksLink() throws Exception {
        String payload=java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("aes-256-gcm:secret@example.org:8388".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        List<ProfileParameters.Row> rows=ProfileParameters.source(Profile.parse("ss://"+payload));
        assertEquals("example.org",value(rows,"Адрес"));
        assertEquals("8388",value(rows,"Порт"));
        assertEquals("secret",value(rows,"Пароль"));
    }
}
