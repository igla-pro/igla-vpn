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
