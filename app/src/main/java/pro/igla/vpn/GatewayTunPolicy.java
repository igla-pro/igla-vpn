package pro.igla.vpn;

/** Report success only after observing a valid descriptor, interface and its removal. */
final class GatewayTunPolicy {
 static String verdict(boolean descriptor,boolean present,boolean closed,boolean removed){
  if(!descriptor||!present)return "FAIL_CREATE";
  if(!closed||!removed)return "FAIL_CLEANUP";
  return "PASS";
 }
 static boolean allowed(int sdk,boolean permitted,int uid,boolean testNetwork,boolean idle){
  return sdk>=30&&permitted&&uid==2000&&testNetwork&&idle;
 }
 enum Phase { BIND, HANDSHAKE, TUN, NETWORK, UPSTREAM_QA }
 static long timeoutMs(Phase phase){return phase==Phase.BIND?45000:phase==Phase.UPSTREAM_QA?90000:phase==Phase.NETWORK?20000:10000;}
 static String timeout(Phase phase){return "FAIL_TIMEOUT_"+phase.name();}
 static String directVerdict(boolean cancelled,boolean descriptor,boolean present,boolean closed,boolean removed){
  String result=verdict(descriptor,present,closed,removed);
  return cancelled?"FAIL_CANCELLED | cleanup="+result:result;
 }
 static String discovery(boolean standaloneVisible){return standaloneVisible?"test_network":"connectivity/startOrGetTestNetworkService";}
 static boolean transsionRegressionCandidate(String version){return version!=null&&(version.equals("13.6.0")||version.startsWith("13.6.0."));}
 static String networkVerdict(boolean fd,boolean iface,boolean registered,boolean isolated,boolean defaultSafe,boolean teardown,boolean gone,boolean closed,boolean removed){
  if(!fd||!iface)return "FAIL_CREATE";
  if(!registered)return "FAIL_REGISTRATION";
  if(!isolated||!defaultSafe)return "FAIL_ISOLATION";
  if(!teardown||!gone||!closed||!removed)return "FAIL_CLEANUP";
  return "PASS";
 }
 static boolean observerIdentity(int processUid,int packageUid,String pkg){
  return processUid==2000&&packageUid==processUid&&"com.android.shell".equals(pkg);
 }
 static String observedNetworkVerdict(boolean fd,boolean iface,boolean registered,boolean capsObserved,
  boolean isolated,boolean defaultObserved,boolean defaultSafe,boolean teardown,boolean gone,boolean closed,boolean removed){
  if(!fd||!iface)return "FAIL_CREATE";
  if(!registered)return "FAIL_REGISTRATION";
  if(!capsObserved||!defaultObserved)return "FAIL_OBSERVATION";
  return networkVerdict(fd,iface,registered,isolated,defaultSafe,teardown,gone,closed,removed);
 }
 static boolean testInterface(String name){return name!=null&&name.matches("testtun[0-9]+");}
 static String field(String report,String key){
  if(report==null)return null;
  for(String part:report.split(" \\| ")){if(part.startsWith(key+"="))return part.substring(key.length()+1);}
  return null;
 }
 static boolean fieldTrue(String report,String key){return "true".equals(field(report,key));}
 static String newSessionTag(boolean network){
  return (network?"gateway_network_":"gateway_tun_")+java.util.UUID.randomUUID().toString();
 }
 private GatewayTunPolicy(){}
}
