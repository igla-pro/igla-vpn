package pro.igla.vpn;

import org.junit.Test;
import static org.junit.Assert.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

public class AwgListIntegrationTest {
    private static String key(int b){
        byte[] raw=new byte[32];Arrays.fill(raw,(byte)b);
        return Base64.getEncoder().encodeToString(raw);
    }
    private static String config(){
        return "[Interface]\nPrivateKey = "+key(1)+"\nAddress = 10.1.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\n"
            +"[Peer]\nPublicKey = "+key(2)+"\nEndpoint = example.org:51820\nAllowedIPs = 0.0.0.0/0\n";
    }
    @Test public void rawImportRoundTripAndMixedExport(){
        Profile awg=Subscription.decode("# comment\n"+config()).get(0);
        assertTrue(awg.isAwg());
        assertEquals("example.org",awg.awg().host);
        assertEquals(51820,awg.awg().port);
        assertEquals("example.org:51820",ProfileList.displayName(awg));
        assertEquals("AmneziaWG · UDP",XrayConfig.connectionLabel(awg));
        assertTrue(ProfileList.matchesProtocol(awg,"amneziawg"));
        Profile regular=Profile.parse("trojan://test@example.org:443");
        List<Profile> roundTrip=Subscription.decode(ScanPolicy.serialize(Arrays.asList(regular,awg)));
        assertEquals(2,roundTrip.size());
        assertEquals(awg.raw,roundTrip.get(1).raw);
        assertEquals(1,ProfileList.append(Collections.singletonList(awg),Collections.singletonList(roundTrip.get(1))).size());
        assertFalse(ByeDpiUdpPolicy.supports(awg));
        for(ProfileParameters.Row row:ProfileParameters.source(awg)){
            assertFalse(row.value.contains(key(1)));
            assertFalse(row.value.contains(key(2)));
        }
    }
    @Test public void base64EnvelopeAndInvalidProfile(){
        String encoded=Base64.getEncoder().encodeToString(config().getBytes(StandardCharsets.UTF_8));
        assertTrue(Subscription.decode(encoded).get(0).isAwg());
        try{Subscription.decode(config().replace("Address = 10.1.0.2/32","Address = invalid"));fail("invalid address accepted");}
        catch(IllegalArgumentException expected){assertTrue(expected.getMessage().contains("Address"));}
        try{Profile.parse("amneziawg://bad");fail("invalid profile accepted");}
        catch(IllegalArgumentException expected){}
    }
}
