package pro.igla.vpn;
import java.util.List;
final class AlwaysOnPolicy {
 private AlwaysOnPolicy(){}
 static boolean systemStart(String action,boolean supported,boolean systemEnabled,boolean prepared){
  return supported&&systemEnabled&&prepared&&(action==null||"android.net.VpnService".equals(action));
 }
 static int savedIndex(List<Profile> profiles,String id){
  if(id==null||!id.matches("[0-9a-f]{64}"))return -1;
  for(int i=0;i<profiles.size();i++)if(id.equals(ProfileList.identity(profiles.get(i))))return i;
  return -1;
 }
}
