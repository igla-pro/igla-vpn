package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public class ServerSelectionTest {
    private final Profile a=Profile.parse("socks://192.0.2.1:1080#One");
    private final Profile b=Profile.parse("socks://192.0.2.2:1080#Two");
    private final Profile c=Profile.parse("socks://192.0.2.3:1080#Three");

    @Test public void selectionTogglesWithoutTouchingProfileOrder(){
        ServerSelection s=new ServerSelection();
        assertFalse(s.active());
        s.toggle(c);s.toggle(a);
        List<Profile> list=Arrays.asList(a,b,c);
        assertEquals(2,s.count());
        assertEquals(Arrays.asList(a,c),s.snapshot(list));
        assertEquals(Arrays.asList(a,b,c),list);
        assertFalse(s.contains(b));
        s.toggle(c);s.toggle(a);
        assertFalse(s.active());
        assertTrue(s.snapshot(list).isEmpty());
    }
    @Test public void stableIdentitySurvivesReorderAndRenameButNotRemoval(){
        ServerSelection s=new ServerSelection();
        s.toggle(a);s.toggle(c);
        Profile renamed=Profile.parse("socks://192.0.2.1:1080#Renamed");
        List<Profile> changed=Arrays.asList(b,renamed);
        s.retain(changed);
        assertEquals(1,s.count());
        assertTrue(s.contains(renamed));
        assertFalse(s.contains(c));
        assertEquals(Collections.singletonList(renamed),s.snapshot(changed));
        assertEquals(1,Subscription.decode(ScanPolicy.serialize(s.snapshot(changed))).size());
        s.retain(Collections.emptyList());
        assertFalse(s.active());
    }
    @Test public void savedSelectionContainsHashesAndNoCredentials(){
        ServerSelection s=new ServerSelection();
        Profile p=Profile.parse("trojan://secret@192.0.2.1:443#Test");
        s.toggle(p);
        assertTrue(s.save().get(0).matches("[0-9a-f]{64}"));
        ServerSelection restored=new ServerSelection();
        restored.restore(s.save());
        assertTrue(restored.contains(p));
        assertEquals(Collections.singletonList(p),restored.snapshot(Arrays.asList(a,p,b)));
        restored.restore(Arrays.asList("bad","trojan://secret@192.0.2.1:443"));
        assertFalse(restored.active());
    }
    @Test public void exportDoesNotSubstituteOtherProfilesIfSelectedOneDisappears(){
        ServerSelection s=new ServerSelection();
        s.toggle(a);
        assertTrue(s.snapshot(Arrays.asList(b,c)).isEmpty());
        s.clear();
        assertFalse(s.active());
    }
}
