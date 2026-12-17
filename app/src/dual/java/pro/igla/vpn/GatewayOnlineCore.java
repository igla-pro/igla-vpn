package pro.igla.vpn;
import android.content.Context;
import android.net.*;
import android.os.ParcelFileDescriptor;
import java.util.concurrent.Callable;
/** Separate real-profile experiment. Ordinary hotspot never started or modified. */
final class GatewayOnlineCore {
 static void require(Context c,Network uplink)throws Exception{
  ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
  NetworkCapabilities nc=cm.getNetworkCapabilities(uplink);
  IglaApp app=(IglaApp)c.getApplicationContext();
  if(app.state!=IglaApp.State.IDLE||app.checking||app.importing||!uplink.equals(cm.getActiveNetwork())||nc==null||!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)||!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||!(nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)||nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)))throw new SecurityException("Physical uplink or app state changed");
  for(Network n:cm.getAllNetworks()){NetworkCapabilities x=cm.getNetworkCapabilities(n);if(x!=null&&x.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&!GatewayCombinedPolicy.ownVpn(c instanceof GatewayPhoneVpnService||GatewaySharingService.combinedActive,x,cm.getLinkProperties(n),android.os.Process.myUid()))throw new SecurityException("VPN present");}
 }
 static String run(Context context,ParcelFileDescriptor fd,Profile profile,boolean sing,boolean ipv4Only,Network uplink,Callable<String> exchange)throws Exception{
  if(!GatewayCoreQaPolicy.deviceAllowed()||fd==null||!fd.getFileDescriptor().valid())throw new SecurityException("Device diagnostic only");
  require(context,uplink);String config=GatewayOnlineConfig.create(profile,sing,ipv4Only);
  Callable<String> guarded=()->{require(context,uplink);String r=exchange.call();require(context,uplink);return r;};
  return sing?GatewayCoreFixture.singConfigured(context,fd,config,guarded,false,uplink):GatewayCoreFixture.xrayConfigured(context,fd,config,guarded,false,uplink);
 }
 private GatewayOnlineCore(){}
}
