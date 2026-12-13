package pro.igla.vpn;
import org.junit.Test;
import java.util.Arrays;
import java.util.List;
import static org.junit.Assert.*;

public class ProfileListTest {
    @Test public void appendKeepsOrderAndExistingIndices() {
        List<Profile> existing=Subscription.decode("socks://192.0.2.1:1080#one\nss://aes-256-gcm:test@192.0.2.2:8388#two");
        List<Profile> added=Subscription.decode("socks://192.0.2.1:1080#one\ntrojan://test@192.0.2.3:443#three\ntrojan://test@192.0.2.3:443#three");
        List<Profile> result=ProfileList.append(existing,added);
        assertEquals(3,result.size());
        assertSame(existing.get(0),result.get(0));
        assertSame(existing.get(1),result.get(1));
        assertEquals("trojan",result.get(2).protocol);
        assertEquals(2,existing.size());
        assertEquals(3,Subscription.decode(ScanPolicy.serialize(result)).size());
    }
    @Test public void ignoresNamesAndQueryOrderButKeepsCredentialsAndTransport() {
        List<Profile> result=ProfileList.append(Subscription.decode("vless://id@EXAMPLE.org:443?type=ws&path=%2F#old"),
                Subscription.decode("vless://id@example.org:443?path=%2F&type=ws#new\nvless://different@example.org:443?type=ws&path=%2F#other\nvless://id@example.org:443?type=tcp&path=%2F#tcp"));
        assertEquals(3,result.size());
        assertEquals("vless://id@EXAMPLE.org:443?type=ws&path=%2F#old",result.get(0).raw);
        assertEquals(ProfileList.identity(Profile.parse("hy2://pw@192.0.2.1:443#name")),
                ProfileList.identity(Profile.parse("hysteria2://pw@192.0.2.1:443#another")));
        assertNotEquals(ProfileList.identity(Profile.parse("ss://aes-256-gcm:pw@192.0.2.1:443#one")),
                ProfileList.identity(Profile.parse("ss://aes-256-gcm:other@192.0.2.1:443#one")));
    }
    @Test public void vmessIgnoresDisplayNameAndJsonOrder() {
        String a="{\"v\":\"2\",\"ps\":\"A\",\"add\":\"host\",\"port\":\"443\",\"id\":\"id\"}";
        String b="{\"id\":\"id\",\"port\":\"443\",\"add\":\"host\",\"ps\":\"B\",\"v\":\"2\"}";
        String x="vmess://"+java.util.Base64.getEncoder().encodeToString(a.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        String y="vmess://"+java.util.Base64.getEncoder().encodeToString(b.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(ProfileList.identity(Profile.parse(x)),ProfileList.identity(Profile.parse(y)));
    }
    @Test public void verifiedExportsOnlyConfirmedProfiles() {
        List<Profile> items=Subscription.decode("socks://192.0.2.1:1080#one\nsocks://192.0.2.2:1080#two");
        java.util.Set<String> ids=java.util.Collections.singleton(ProfileList.identity(items.get(1)));
        assertEquals(java.util.Collections.singletonList(items.get(1)),ProfileList.verified(items,ids));
        assertTrue(ProfileList.verified(items,java.util.Collections.emptySet()).isEmpty());
    }
    @Test public void engineChoiceIsStrictExceptBoth() {
        assertTrue(EngineManager.permits(EngineManager.AUTO,EngineManager.XRAY));
        assertTrue(EngineManager.permits(EngineManager.AUTO,EngineManager.SING));
        assertFalse(EngineManager.permits(EngineManager.XRAY,EngineManager.SING));
        assertFalse(EngineManager.permits(EngineManager.SING,EngineManager.XRAY));
    }
    @Test public void exactProtocolFilteringIncludesHysteriaAlias() {
        Profile p=Profile.parse("hy2://test@192.0.2.1:443");
        assertTrue(ProfileList.matchesProtocol(p,"hysteria2"));
        assertTrue(ProfileList.matchesProtocol(p,""));
        assertFalse(ProfileList.matchesProtocol(p,"ss"));
        assertTrue(ProfileList.matchesProtocol(Profile.parse("socks://192.0.2.1:1080"),"SOCKS"));
    }
    @Test public void deletionRemapsSelection() {
        assertEquals(1,ProfileList.afterDelete(2,0,2));
        assertEquals(0,ProfileList.afterDelete(0,0,2));
        assertEquals(1,ProfileList.afterDelete(2,2,2));
        assertEquals(0,ProfileList.afterDelete(0,0,0));
    }
}
