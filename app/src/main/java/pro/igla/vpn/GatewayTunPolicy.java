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
 private GatewayTunPolicy(){}
}
