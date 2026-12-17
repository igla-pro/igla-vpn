package pro.igla.vpn;
import android.net.*;
final class GatewayCombinedPolicy {
 static final String PHONE4="10.83.90.1",PHONE6="fd83:90::1",PHONE_CIDR=PHONE4+"/30",PHONE6_CIDR=PHONE6+"/126";
 static boolean owns(boolean enabled,boolean vpn,int owner,int expected,boolean address){return enabled&&vpn&&owner>=10000&&owner==expected&&address;}
 static final String OWNER_CHECK_DESCRIPTOR="pro.igla.vpn.GatewayOwnerCheck";
 static final int OWNER_CHECK=android.os.IBinder.FIRST_CALL_TRANSACTION;
 static boolean needsOwnerProof(boolean combined,boolean vpn,boolean test,int owner,int expected,boolean address){return combined&&vpn&&!test&&owner==-1&&expected>=10000&&address;}
 static boolean ownerProofAccepted(boolean candidate,boolean callbackVerified){return candidate&&callbackVerified;}
 static boolean ownVpn(boolean enabled,NetworkCapabilities nc,LinkProperties lp,int uid){
  if(nc==null||lp==null)return false;boolean address=false;
  for(LinkAddress a:lp.getLinkAddresses())if(a.getPrefixLength()==30&&PHONE4.equals(a.getAddress().getHostAddress()))address=true;
  return owns(enabled,nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN),nc.getOwnerUid(),uid,address);
 }
 static String rejection(boolean enabled,boolean vpn,int owner,int expected,boolean address){
  if(!enabled)return "COMBINED_DISABLED";
  if(!vpn)return "NOT_VPN";
  if(expected<10000)return "EXPECTED_UID_INVALID";
  if(owner<0)return "OWNER_UID_HIDDEN";
  if(owner!=expected)return "OWNER_UID_MISMATCH";
  if(!address)return "PHONE_ADDRESS_MISMATCH";
  return owns(enabled,vpn,owner,expected,address)?"OWN_VPN":"OWNER_UID_INVALID";
 }
 static String rejectedNetwork(String network,String iface,boolean enabled,boolean vpn,boolean test,int owner,int expected,boolean address,boolean internet,boolean notVpn){
  return " | rejectedNet="+safeLabel(network)+" | rejectedIface="+safeLabel(iface)+" | rejectedVpn="+vpn+" | rejectedTest="+test+" | rejectedOwnerUid="+owner+" | expectedOwnerUid="+expected+" | rejectedPhoneAddress="+address+" | rejectedInternet="+internet+" | rejectedNotVpn="+notVpn+" | rejectedReason="+rejection(enabled,vpn,owner,expected,address);
 }
 private static String safeLabel(String s){return s!=null&&s.matches("[A-Za-z0-9_.-]{1,48}")?s:"unknown";}
 static boolean fresh(long last,long now){return now>=last&&now-last<=15000;}
 private GatewayCombinedPolicy(){}
}
