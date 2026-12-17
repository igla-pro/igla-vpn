package pro.igla.vpn;
import android.net.*;
final class GatewaySharingPolicy {
 static boolean validType(int t){return t==0||t==1;}
 static boolean matches(String iface,String[] regex){
  if(iface==null||!iface.matches("[a-zA-Z0-9_.-]{1,32}")||regex==null)return false;
  for(String r:regex)if(r!=null&&iface.matches(r))return true;return false;
 }
 // Only persistent sharing permits unknown operator IP. Proof remains unverified independently.
 static boolean baselineAllowed(boolean persistent,String ip){return GatewayExternalPolicy.publicV4(ip)||(persistent&&"unknown".equals(ip));}
 static boolean heartbeatExpired(long previous,long now){return now<previous||now-previous>90000;}
 static long rate(long prior,long current,long millis){return prior<0||current<prior||millis<=0?-1:Math.round((current-prior)*8000.0/millis);}
 static boolean localDownstream(String expected,NetworkCapabilities caps,LinkProperties lp){
  if(expected==null||caps==null||lp==null||!expected.equals(lp.getInterfaceName())||caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||lp.getLinkAddresses().isEmpty()||!lp.getDnsServers().isEmpty())return false;
  for(LinkAddress a:lp.getLinkAddresses())if(!GatewayOfflinePolicy.localPrefix(a.getAddress().getAddress(),a.getPrefixLength()))return false;
  for(RouteInfo r:lp.getRoutes())if(r.isDefaultRoute()||r.hasGateway()||!expected.equals(r.getInterface())||!GatewayOfflinePolicy.localPrefix(r.getDestination().getAddress().getAddress(),r.getDestination().getPrefixLength()))return false;
  return true;
 }
 static boolean cleanupConfirmed(String report){return GatewayTunPolicy.fieldTrue(report,"cleanupComplete")&&GatewayTunPolicy.fieldTrue(report,"tetherStopped")&&GatewayTunPolicy.fieldTrue(report,"networkGone")&&(!GatewayTunPolicy.fieldTrue(report,"preferenceMutationAttempted")||GatewayTunPolicy.fieldTrue(report,"preferenceResetAck"));}
 private GatewaySharingPolicy(){}
}
