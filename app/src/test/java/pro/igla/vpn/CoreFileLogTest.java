package pro.igla.vpn;
import org.junit.Test;import static org.junit.Assert.*;import java.io.*;import java.nio.file.Files;
public class CoreFileLogTest{
 @Test public void capturesOnlyNewNativeBytes()throws Exception{
  File dir=Files.createTempDirectory("igla-core-log-test").toFile();CoreFileLog log=new CoreFileLog(dir,true);
  try{
   Files.write(log.files[0].toPath(),"old\n".getBytes("UTF-8"));
   CoreFileLog.Cursor cursor=log.cursor();
   Files.write(log.files[0].toPath(),"udp:192.0.2.1:443 accepted\n".getBytes("UTF-8"),java.nio.file.StandardOpenOption.APPEND);
   Files.write(log.files[1].toPath(),"[Error] failed to process connection\n".getBytes("UTF-8"));
   CoreFileLog.Result result=cursor.read();assertEquals(2,result.entries.size());assertTrue(result.entries.get(0).line().contains("192.0.2.1"));assertFalse(result.entries.get(0).line().contains("old"));assertEquals("E",result.entries.get(1).level);
  }finally{log.close();}
  assertFalse(dir.exists());
 }
 @Test public void boundsReads(){assertEquals(100,CoreFileLog.readStart(100,200,false));assertEquals(0,CoreFileLog.readStart(300,200,true));assertEquals(1000000-CoreFileLog.READ_LIMIT,CoreFileLog.readStart(0,1000000,false));}
}
