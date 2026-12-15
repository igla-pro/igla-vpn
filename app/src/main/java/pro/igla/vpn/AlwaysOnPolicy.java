package pro.igla.vpn;
import java.util.List;
final class AlwaysOnPolicy {
 private AlwaysOnPolicy(){}
 static boolean systemStart(String action,boolean supported,boolean systemEnabled,boolean prepared){
  return systemStart(action,supported,systemEnabled,prepared,false);
 }
 static boolean systemStart(String action,boolean supported,boolean systemEnabled,boolean prepared,boolean stickyRestart){
  // The explicit protected system intent is authoritative during bootstrap.
  // isAlwaysOn() can remain false until a TUN is established.
  return supported&&prepared&&("android.net.VpnService".equals(action)||(action==null&&(systemEnabled||stickyRestart)));
 }
 static boolean needsApi35UnbindGuard(int api,boolean supported,boolean systemEnabled){
  return api==35&&supported&&systemEnabled;
 }
 // Reserve cold engine startup time separately from the configured HTTPS budget.
 static long preflightBudgetMs(long probeMs,boolean bootstrap){
  return probeMs+(bootstrap?20000L:0L);
 }
 // Finite retries: do not keep an unverified foreground session indefinitely.
 static long bootstrapRetryMs(int failures,boolean bootstrap,boolean prepared,boolean safeCleanup,boolean transientFailure){
  if(!bootstrap||!prepared||!safeCleanup||!transientFailure||failures<1||failures>5)return -1;
  return 1000L<<(failures-1);
 }
 static int savedIndex(List<Profile> profiles,String id){
  if(id==null||!id.matches("[0-9a-f]{64}"))return -1;
  for(int i=0;i<profiles.size();i++)if(id.equals(ProfileList.identity(profiles.get(i))))return i;
  return -1;
 }
}
