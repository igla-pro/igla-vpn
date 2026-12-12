package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class ProfileTest {
 @Test public void vless(){assertEquals("vless",Profile.parse("vless://example@example.org:443").protocol);}
 @Test(expected=IllegalArgumentException.class) public void invalid(){Profile.parse("https://example.org");}
 @Test(expected=IllegalArgumentException.class) public void missingPort(){Profile.parse("trojan://secret@example.org");}
}