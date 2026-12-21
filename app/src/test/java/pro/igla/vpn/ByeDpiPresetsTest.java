package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;

public class ByeDpiPresetsTest {
    @Test public void bundledCatalogHasAllUniquePresets(){
        java.util.List<ByeDpiPresets.Entry> entries=ByeDpiPresets.external(ByeDpiPresets.BUNDLED);
        assertEquals(59,entries.size());
        for(ByeDpiPresets.Entry entry:entries){
            assertNotNull(entry.name+": "+entry.reason,entry.strategy);
            assertEquals(entry.strategy.args,ByeDpiPresets.selected(entry.key()).args);
        }
    }
    @Test public void unsupportedOptionsAreNotSilentlyRemoved(){
        assertEquals(java.util.Arrays.asList("-d1","-At,r,s,c","-a1"),
                ByeDpiPresets.external("-d1 -At,r,s,c -a1").get(0).strategy.args);
        assertNull(ByeDpiPresets.external("-d1 -Aa -a1").get(0).strategy);
        assertNull(ByeDpiPresets.external("-d1 -Az -a1").get(0).strategy);
        ByeDpiScanner.Strategy template=ByeDpiPresets.external("-n {sni} -a1").get(0).strategy;
        assertNotNull(template);
        assertEquals(java.util.Arrays.asList("-n","example.org","-a1"),ByeDpiPresets.resolve(template,"example.org").args);
        try{ByeDpiPresets.resolve(template,"127.0.0.1");fail();}catch(IllegalArgumentException expected){}
        assertNull(ByeDpiPresets.external("-d1 --port 9999").get(0).strategy);
        assertNull(ByeDpiPresets.external("-l/etc/passwd").get(0).strategy);
        assertEquals(java.util.Arrays.asList("-d1","-s3+s","-a1"),
                ByeDpiPresets.external("-d1 -s3+s -a1").get(0).strategy.args);
    }
    @Test public void everyBundledCandidateCanBeSubmittedToLocalNativeStartupTest(){
        for(ByeDpiPresets.Entry e:ByeDpiPresets.external(ByeDpiPresets.BUNDLED)){
            assertNotNull(ByeDpiPresets.nativeProbe(e));
            assertFalse(ByeDpiPresets.nativeProbe(e).args.contains("{sni}"));
        }
    }
    @Test public void repeatedLinesAreDeduplicated(){
        assertEquals(1,ByeDpiPresets.external("-d7 -a1\n-d7 -a1").size());
    }
}
