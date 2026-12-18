package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class RecoveryPolicyTest {
 @Test public void boundedBackoffAndPowerSave(){
  assertEquals(1000,RecoveryPolicy.backoffMs(1));assertEquals(2000,RecoveryPolicy.backoffMs(2));assertEquals(4000,RecoveryPolicy.backoffMs(3));assertEquals(4000,RecoveryPolicy.backoffMs(100));
  assertEquals(15000,RecoveryPolicy.healthDelayMs(15,false,true));
  assertEquals(180000,RecoveryPolicy.healthDelayMs(15,true,true));assertEquals(180000,RecoveryPolicy.healthDelayMs(30,false,false));
  assertEquals(180000,RecoveryPolicy.healthDelayMs(120,true,false));
 }
 @Test public void onlyCurrentUnderlyingLoss(){
  assertTrue(RecoveryPolicy.lostCurrent(true,true,false,4,4,"wifi","wifi"));
  assertFalse(RecoveryPolicy.lostCurrent(true,true,false,4,4,"wifi","mobile"));
  assertFalse(RecoveryPolicy.lostCurrent(true,true,false,4,5,"wifi","wifi"));
  assertFalse(RecoveryPolicy.lostCurrent(false,true,false,4,4,"wifi","wifi"));
  assertFalse(RecoveryPolicy.lostCurrent(true,false,false,4,4,"wifi","wifi"));
  assertFalse(RecoveryPolicy.lostCurrent(true,true,true,4,4,"wifi","wifi"));
  assertFalse(RecoveryPolicy.lostCurrent(true,true,false,4,4,null,"wifi"));
 }
 @Test public void settingsMigration()throws Exception{
  RecoverySettings legacy=RecoverySettings.deserialize("{\"version\":1,\"enabled\":true,\"backupId\":\"\",\"retries\":2}");
  assertEquals(15,legacy.healthSeconds);assertTrue(legacy.monitorHandover);
  RecoverySettings value=RecoverySettings.deserialize(new RecoverySettings(true,"",3,120,false).serialize());
  assertEquals(120,value.healthSeconds);assertFalse(value.monitorHandover);assertEquals(3,value.retries);
  try{new RecoverySettings(true,"",1,1,true);fail();}catch(IllegalArgumentException expected){}
 }
}
