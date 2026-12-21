package pro.igla.vpn;
import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;
public class ServerFiltersTest {
    @Test public void anyMatchesSelectedValuesOnly(){
        assertTrue(ServerFilters.any("vless,hy2", "vless"::equals));
        assertTrue(ServerFilters.any("vless,hy2", "hy2"::equals));
        assertFalse(ServerFilters.any("vless,hy2", "trojan"::equals));
        assertTrue(ServerFilters.any("", value->false));
    }
    @Test public void categoriesComposeWithoutChangingNoneSemantics(){
        List<String> reality=Arrays.asList("TCP","REALITY","Vision");
        assertTrue(ServerFilters.security("TLS,REALITY",reality));
        assertFalse(ServerFilters.security("TLS,none",reality));
        assertTrue(ServerFilters.flow("Vision,none",reality));
        assertFalse(ServerFilters.flow("none",reality));
        assertFalse(ServerFilters.any("UDP,gRPC",reality::contains));
        assertTrue(ServerFilters.byeDpi("yes,no",true));
        assertTrue(ServerFilters.byeDpi("yes,no",false));
    }
    @Test public void allAndEmptyAreUnrestrictedAndOrderIsStable(){
        String[] known={"","a","b","c"};
        assertEquals("",ServerFilters.encode(new HashSet<>(Arrays.asList("a","b","c")),known));
        assertEquals("",ServerFilters.encode(Collections.emptySet(),known));
        assertEquals("a,c",ServerFilters.encode(new HashSet<>(Arrays.asList("c","a")),known));
    }
}
