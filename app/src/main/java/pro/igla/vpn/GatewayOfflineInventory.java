package pro.igla.vpn;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.LinkProperties;
import android.net.RouteInfo;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

/** Diagnostic only. No allowance for unowned networks is inferred from these observations. */
final class GatewayOfflineInventory {
 private static final int MAX_NETWORKS=32;
 static String inspect(ConnectivityManager cm,String owned){return inspect(cm,owned,false);}
 static String inspect(ConnectivityManager cm,String owned,boolean oneAp){
  if(cm==null)return "inventoryStatus=NO_MANAGER";
  try{
   Network active=cm.getActiveNetwork();
   Network[] nets=cm.getAllNetworks();
   if(nets==null)return "inventoryStatus=UNAVAILABLE";
   List<String> out=new ArrayList<>();
   int count=Math.min(nets.length,MAX_NETWORKS);
   for(int i=0;i<count;i++){
    Network n=nets[i];String id=GatewaySystemSnapshot.safeNetId(n.toString());
    NetworkCapabilities caps=cm.getNetworkCapabilities(n);LinkProperties lp=cm.getLinkProperties(n);
    String iface=lp==null?"unknown":GatewaySystemSnapshot.safeIface(lp.getInterfaceName());
    if(caps==null||lp==null){out.add(id+":iface="+iface+",capsPresent="+(caps!=null)+",linksPresent="+(lp!=null)+",role=UNVERIFIED");continue;}
    int defaults=0,gateways=0,nonUnicast=0;
    String stacked=stackedCount(lp);
    for(RouteInfo route:lp.getRoutes()){
     if(route.isDefaultRoute())defaults++;
     if(route.hasGateway())gateways++;
     if(route.getType()!=1)nonUnicast++;
    }
    TreeSet<String> transports=new TreeSet<>();
    String[] names={"CELLULAR","WIFI","BLUETOOTH","ETHERNET","VPN","WIFI_AWARE","LOWPAN","TEST","USB","THREAD","SATELLITE"};
    for(int transport=0;transport<names.length;transport++)if(caps.hasTransport(transport))transports.add(names[transport]);
    String capsIds=java.util.Arrays.toString(caps.getCapabilities()).replace(" ","").replace('[','(').replace(']',')');
    boolean internet=caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
    boolean validated=caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
    boolean own=owned!=null&&owned.equals(iface)&&caps.hasTransport(7)&&!internet;
    out.add(id+":iface="+iface+",transports="+GatewaySystemSnapshot.join(transports)+",capIds="+capsIds
     +",internet="+internet+",validated="+validated+",notVpn="+caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
     +",restricted="+!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
     +",defaultRoutes="+defaults+",gatewayRoutes="+gateways+",routeCount="+lp.getRoutes().size()
     +",nonUnicastRoutes="+nonUnicast+",stackedLinks="+stacked+",dnsCount="+lp.getDnsServers().size()
     +",addressCount="+lp.getLinkAddresses().size()+",active="+n.equals(active)+",role="+(own?"OWNED_TEST":localAp(caps,lp,oneAp,n.equals(active))?"LOCAL_AP_ALLOWED":"FOREIGN_BLOCKED"));
   }
   return "inventoryStatus=OK | inventoryCount="+nets.length+" | inventoryTruncated="+(nets.length>MAX_NETWORKS)
    +" | activeNetId="+(active==null?"none":GatewaySystemSnapshot.safeNetId(active.toString()))
    +" | networkInventory="+(out.isEmpty()?"none":String.join(";",out));
  }catch(Exception e){return "inventoryStatus=ERROR_"+e.getClass().getSimpleName();}
 }
 // Optional vendor/API diagnostic: absence or denial must not suppress the inventory.
 private static String stackedCount(LinkProperties lp){
  try{Object value=lp.getClass().getMethod("getStackedLinks").invoke(lp);return value instanceof java.util.Collection?Integer.toString(((java.util.Collection<?>)value).size()):"unknown";}
  catch(Exception e){return "unknown";}
 }
 // Reused by the actual guard and the diagnostic report, not just display.
 static boolean localAp(NetworkCapabilities caps,LinkProperties lp,boolean oneAp,boolean active){
  if(caps==null||lp==null||!"ap0".equals(lp.getInterfaceName()))return false;
  boolean wifiOnly=caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
  // Android 15 transports; hasTransport returns false for unsupported IDs.
  for(int transport=0;transport<=10;transport++)if(transport!=NetworkCapabilities.TRANSPORT_WIFI&&caps.hasTransport(transport))wifiOnly=false;
  int defaults=0,gateways=0;boolean local=true;
  for(android.net.LinkAddress addr:lp.getLinkAddresses())
   if(!GatewayOfflinePolicy.localPrefix(addr.getAddress().getAddress(),addr.getPrefixLength()))local=false;
  for(RouteInfo route:lp.getRoutes()){
   if(route.isDefaultRoute())defaults++;
   if(route.hasGateway())gateways++;
   android.net.IpPrefix prefix=route.getDestination();
   if(route.getType()!=1||!"ap0".equals(route.getInterface())||prefix==null
      ||!GatewayOfflinePolicy.localPrefix(prefix.getAddress().getAddress(),prefix.getPrefixLength()))local=false;
  }
  return GatewayOfflinePolicy.localAp(oneAp,lp.getInterfaceName(),wifiOnly,
    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN),caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),active,
    defaults,gateways,lp.getDnsServers().size(),lp.getLinkAddresses().size(),local,"0".equals(stackedCount(lp)));
 }
 private GatewayOfflineInventory(){}
}
