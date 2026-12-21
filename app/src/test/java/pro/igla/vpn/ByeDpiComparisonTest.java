package pro.igla.vpn;

import org.junit.Test;
import java.util.Arrays;
import java.util.Collections;
import static org.junit.Assert.*;

public class ByeDpiComparisonTest {
    private ByeDpiScanner.Strategy strategy(String name,String... args){
        return new ByeDpiScanner.Strategy(name,Arrays.asList(args));
    }
    private ByeDpiComparison.Outcome outcome(ByeDpiComparison.Status status){
        return new ByeDpiComparison.Outcome(status,status==ByeDpiComparison.Status.PASS?123:-1,"");
    }
    @Test public void cachedStrategyPreservedAndAlternativeDistinct(){
        ByeDpiScanner.Strategy cached=strategy("Saved","--split","1");
        ByeDpiScanner.Strategy alias=strategy("Alias","--split","1");
        ByeDpiScanner.Strategy alt=strategy("Disorder","--disorder","1");
        ByeDpiComparison.Plan p=ByeDpiComparison.plan(cached,Arrays.asList(ByeDpiComparison.CONTROL,alias,alt));
        assertSame(cached,p.current);assertSame(alt,p.alternative);assertTrue(p.cached);
        assertTrue(ByeDpiComparison.CONTROL.args.isEmpty());
    }
    @Test public void unverifiedCandidateIsNotCalledCurrent(){
        ByeDpiScanner.Strategy split=strategy("Split","--split","1");
        ByeDpiComparison.Plan p=ByeDpiComparison.plan(null,Arrays.asList(ByeDpiComparison.CONTROL,split));
        assertFalse(p.cached);assertSame(split,p.current);assertNull(p.alternative);
        assertTrue(p.currentLabel().contains("Кандидат"));
        assertNull(ByeDpiComparison.plan(null,Collections.emptyList()).current);
    }
    @Test public void noModificationMayBeCurrentButAlternativeIsModified(){
        ByeDpiScanner.Strategy split=strategy("Split","--split","1");
        ByeDpiComparison.Plan p=ByeDpiComparison.plan(ByeDpiComparison.CONTROL,Arrays.asList(ByeDpiComparison.CONTROL,split));
        assertSame(ByeDpiComparison.CONTROL,p.current);assertSame(split,p.alternative);
    }
    @Test public void distinguishStrategyChainAndInfrastructure(){
        ByeDpiComparison.Outcome pass=outcome(ByeDpiComparison.Status.PASS),fail=outcome(ByeDpiComparison.Status.FAIL),
            error=outcome(ByeDpiComparison.Status.ERROR),skip=ByeDpiComparison.Outcome.skipped();
        assertTrue(ByeDpiComparison.conclusion(pass,pass,fail,pass).contains("зависит от стратегии"));
        assertTrue(ByeDpiComparison.conclusion(pass,fail,fail,skip).contains("SOCKS/цепочку"));
        assertTrue(ByeDpiComparison.conclusion(fail,fail,fail,fail).contains("нельзя приписать ByeDPI"));
        assertTrue(ByeDpiComparison.conclusion(pass,error,fail,pass).contains("причину сравнить нельзя"));
        assertTrue(ByeDpiComparison.conclusion(pass,pass,pass,pass).contains("не воспроизведён"));
    }
}
