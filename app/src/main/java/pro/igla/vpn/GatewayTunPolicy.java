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
 enum Phase { BIND, HANDSHAKE, TUN }
 static long timeoutMs(Phase phase){return phase==Phase.BIND?45000:10000;}
 static String timeout(Phase phase){return "FAIL_TIMEOUT_"+phase.name();}
 static String directVerdict(boolean cancelled,boolean descriptor,boolean present,boolean closed,boolean removed){
  String result=verdict(descriptor,present,closed,removed);
  return cancelled?"FAIL_CANCELLED | cleanup="+result:result;
 }
 static String discovery(boolean standaloneVisible){return standaloneVisible?"test_network":"connectivity/startOrGetTestNetworkService";}
 private GatewayTunPolicy(){}
}
