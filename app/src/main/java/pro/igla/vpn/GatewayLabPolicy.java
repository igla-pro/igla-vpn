package pro.igla.vpn;

/** Permission preflight only: never treats a permission grant as a verified data path. */
final class GatewayLabPolicy {
 enum Action { OPEN_MANAGER, REQUEST_PERMISSION, REFRESH, UNSUPPORTED, PENDING }
 static Action action(int sdk,boolean alive,int version,boolean granted,boolean rationale,boolean failed,boolean pending){
  if(sdk<30)return Action.UNSUPPORTED;
  if(!alive||version<13)return Action.OPEN_MANAGER;
  if(failed)return Action.REFRESH;
  if(granted)return Action.REFRESH;
  if(pending)return Action.PENDING;
  return rationale?Action.OPEN_MANAGER:Action.REQUEST_PERMISSION;
 }
 enum State { UNSUPPORTED, NOT_RUNNING, OLD_SERVER, NEED_PERMISSION, WRONG_UID, MISSING_PRIVILEGES, CHECK_FAILED, PREFLIGHT_OK }
 static State evaluate(int sdk, boolean alive, int version, boolean granted, int uid, boolean testNetwork, boolean tether, boolean failed) {
  if(sdk<30)return State.UNSUPPORTED;
  if(failed)return State.CHECK_FAILED;
  if(!alive)return State.NOT_RUNNING;
  if(version<13)return State.OLD_SERVER;
  if(!granted)return State.NEED_PERMISSION;
  if(uid!=2000)return State.WRONG_UID;
  if(!testNetwork||!tether)return State.MISSING_PRIVILEGES;
  return State.PREFLIGHT_OK;
 }
 private GatewayLabPolicy(){}
}
