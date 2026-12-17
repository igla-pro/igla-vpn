package pro.igla.vpn;
import org.junit.Test;import static org.junit.Assert.*;
public class CallLogWindowTest{
 private static String row(String ts,String pid,String tag,String msg){return ts+" "+pid+" 43 I "+tag+" : "+msg;}
 @Test public void capturesOnlyOwnWindow(){
  CallLogWindow w=new CallLogWindow("42","MARK","12-17 16:00:00.000",20,10000);
  String now="12-17 16:00:02.000";
  w.accept(row("12-17 15:59:59.999","42","Native","old"),now);
  w.accept(row("12-17 16:00:00.000","42","IglaCallQA"," MARK  "),now);
  w.accept(row("12-17 16:00:00.100","99","Native","other"),now);
  String raw=row("12-17 16:00:00.200","42","Native","UDP connection failed: 192.0.2.1");
  w.accept(raw,now);w.requestEnd(now);
  assertTrue(w.accept(row(now,"42","IglaCallQA","MARK_END "),now));
  assertTrue(w.complete());assertEquals(1,w.entries().size());assertEquals(raw,w.entries().get(0).line());
 }
 @Test public void missingMarkerStillReturnsTimestampBoundedData(){
  CallLogWindow w=new CallLogWindow("42","MARK","12-17 16:00:00.000",20,10000);
  String now="12-17 16:00:02.000";w.requestEnd(now);
  w.accept(row("12-17 15:59:59.999","42","Native","old"),now);
  w.accept(row("12-17 16:00:01.000","42","Native","buffer error"),now);
  w.accept(row("12-17 16:00:03.000","42","Native","late"),"12-17 16:00:04.000");
  assertFalse(w.complete());assertEquals(1,w.entries().size());assertTrue(w.status().contains("начало нет"));
 }
 @Test public void boundedAndYearRollover(){
  CallLogWindow w=new CallLogWindow("42","MARK","12-31 23:59:59.000",1,10000);
  String now="01-01 00:00:01.000";w.requestEnd(now);
  w.accept(row("12-31 23:59:59.000","42","IglaCallQA","MARK"),now);
  w.accept(row("01-01 00:00:00.000","42","Native","first"),now);
  w.accept(row("01-01 00:00:00.100","42","Native","second"),now);
  w.accept(row(now,"42","IglaCallQA","MARK_END"),now);
  assertEquals(1,w.entries().size());assertFalse(w.complete());
 }
}
