package pro.igla.vpn;

/** Release acceptance gate, not a packet filter or an implemented kill switch. */
final class GatewayReleasePolicy {
 static String blocker(boolean setter,boolean restore,boolean callback,boolean stop,
   boolean selected,boolean datapath,boolean noLeak,boolean externalClient){
  if(!setter||!restore||!callback||!stop)return "UPSTREAM_CONTROL_UNVERIFIED";
  if(!selected)return "UPSTREAM_SELECTION_UNVERIFIED";
  if(!datapath)return "DATAPATH_UNVERIFIED";
  if(!noLeak)return "FAIL_CLOSED_UNVERIFIED";
  if(!externalClient)return "EXTERNAL_CLIENT_UNVERIFIED";
  return "EVIDENCE_COMPLETE";
 }
 private GatewayReleasePolicy(){}
}
