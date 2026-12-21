package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class ConnectionLatencyStatsTest {
    @Test public void reportsOnlyNewSocketsAndKeepsSubMillisecondPrecision(){
        ConnectionLatencyStats stats=new ConnectionLatencyStats();
        stats.record(100000000,200000000,300000000);
        ConnectionLatencyStats.Snapshot before=stats.snapshot();
        assertTrue(stats.snapshot().since(before).contains("нет новых"));
        stats.record(100000,200000,500000);
        stats.record(300000,400000,900000);
        String result=stats.snapshot().since(before);
        assertTrue(result.contains("сокетов 2"));
        assertTrue(result.contains("protect 0.20"));
        assertTrue(result.contains("bind 0.30"));
        assertTrue(result.contains("0.70"));
    }
}
