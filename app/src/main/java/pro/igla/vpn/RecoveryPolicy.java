package pro.igla.vpn;
final class RecoveryPolicy {
 private RecoveryPolicy(){}
 static long backoffMs(int failures){
  if(failures<1)throw new IllegalArgumentException("attempt");
  return 1000L << Math.min(2,failures-1);
 }
 static long healthDelayMs(int seconds,boolean saver,boolean interactive){
  return Math.max(seconds,saver||!interactive?180:15)*1000L;
 }
 static boolean lostCurrent(boolean enabled,boolean active,boolean stopping,long observed,long session,Object expected,Object lost){
  return enabled&&active&&!stopping&&observed==session&&expected!=null&&expected.equals(lost);
 }
}
