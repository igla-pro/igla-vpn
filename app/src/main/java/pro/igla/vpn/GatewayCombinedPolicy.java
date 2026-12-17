package pro.igla.vpn;
import android.net.*;
final class GatewayCombinedPolicy {
 static final String PHONE4="10.83.90.1",PHONE6="fd83:90::1",PHONE_CIDR=PHONE4+"/30",PHONE6_CIDR=PHONE6+"/126";
 static boolean owns(boolean enabled,boolean vpn,int owner,int expected,boolean address){return enabled&&vpn&&owner>=10000&&owner==expected&&address;}
 static boolean ownVpn(boolean enabled,NetworkCapabilities nc,LinkProperties lp,int uid){
  if(nc==null||lp==null)return false;boolean address=false;
  for(LinkAddress a:lp.getLinkAddresses())if(a.getPrefixLength()==30&&PHONE4.equals(a.getAddress().getHostAddress()))address=true;
  return owns(enabled,nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN),nc.getOwnerUid(),uid,address);
 }
 static boolean fresh(long last,long now){return now>=last&&now-last<=15000;}
 private GatewayCombinedPolicy(){}
}
