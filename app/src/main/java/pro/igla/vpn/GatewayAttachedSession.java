package pro.igla.vpn;
import android.content.Context;
import android.net.*;
/** Immutable identity of the actual verified phone session. Never persist private inlet credentials. */
final class GatewayAttachedSession {
 static volatile String lastCaptureStatus="NO_VERIFIED_SESSION";
 final Profile profile;final String engine;final Network physical,vpn;final String iface;final ShareUpstream inlet;final ConnectionSettings connection;
 private GatewayAttachedSession(Profile p,String e,Network n,Network v,String i,ShareUpstream s,ConnectionSettings c){profile=p;engine=e;physical=n;vpn=v;iface=i;inlet=s;connection=c;}
 static GatewayAttachedSession capture(Context context,Profile p,String engine,Network physical,ShareUpstream inlet,ConnectionSettings c,boolean lockdown){
  if(p==null||physical==null||inlet==null||c==null){lastCaptureStatus="SESSION_OR_INLET_MISSING";return null;}
  if(lockdown){lastCaptureStatus="LOCKDOWN_ACTIVE";return null;}
  if(c.ipMode==ConnectionSettings.IpMode.IPV6){lastCaptureStatus="IPV6_ONLY_UNSUPPORTED";return null;}
  try{
   ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
   NetworkCapabilities phy=cm.getNetworkCapabilities(physical);
   if(phy==null||!phy.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)||!phy.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)||!phy.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)){lastCaptureStatus="VALIDATED_CELLULAR_REQUIRED";return null;}
   Network found=null;String name=null;boolean vpnSeen=false,normalSeen=false,ownerMismatch=false;
   for(Network n:cm.getAllNetworks()){
    NetworkCapabilities caps=cm.getNetworkCapabilities(n);LinkProperties lp=cm.getLinkProperties(n);
    if(caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)){vpnSeen=true;if(normalAddress(lp)){normalSeen=true;if(caps.getOwnerUid()!=android.os.Process.myUid())ownerMismatch=true;}}
    if(!normalOwner(caps,lp,android.os.Process.myUid()))continue;
    if(found!=null){lastCaptureStatus="AMBIGUOUS_VPN_NETWORK";return null;}found=n;name=lp.getInterfaceName();
   }
   if(found==null||name==null){lastCaptureStatus=ownerMismatch?"VPN_OWNER_UNVERIFIED":normalSeen?"VPN_INTERFACE_UNAVAILABLE":vpnSeen?"VPN_TUN_ADDRESS_UNVERIFIED":"VPN_NETWORK_NOT_VISIBLE";return null;}
   lastCaptureStatus="ACTIVE_VPN_OWNER_VERIFIED";
   return new GatewayAttachedSession(p,engine,physical,found,name,inlet,c);
  }catch(RuntimeException e){lastCaptureStatus="VPN_NETWORK_QUERY_"+e.getClass().getSimpleName();return null;}
 }
 static boolean normalAddress(LinkProperties lp){
  if(lp==null)return false;
  for(LinkAddress a:lp.getLinkAddresses())if(a.getPrefixLength()==30&&("10.83.0.1".equals(a.getAddress().getHostAddress())||"10.83.0.2".equals(a.getAddress().getHostAddress())))return true;
  return false;
 }
 static boolean normalOwner(NetworkCapabilities c,LinkProperties lp,int uid){return c!=null&&c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&c.getOwnerUid()==uid&&uid>=10000&&normalAddress(lp);}
 boolean valid(Context context){
  IglaApp app=(IglaApp)context.getApplicationContext();if(app.attachedSession!=this||app.state!=IglaApp.State.ACTIVE||app.systemLockdown)return false;
  ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
  NetworkCapabilities p=cm.getNetworkCapabilities(physical);LinkProperties lp=cm.getLinkProperties(vpn);
  return p!=null&&p.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)&&p.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)&&p.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)&&normalOwner(cm.getNetworkCapabilities(vpn),lp,android.os.Process.myUid())&&iface.equals(lp.getInterfaceName());
 }
}
