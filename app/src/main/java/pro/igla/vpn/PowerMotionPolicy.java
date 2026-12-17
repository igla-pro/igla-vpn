package pro.igla.vpn;
/** Presentation only: never starts, stops or verifies a VPN. */
final class PowerMotionPolicy {
 enum Phase { OFF, CONNECTING, ON, DISCONNECTING }
 static Phase phase(String state){
  switch(state){
   case "PERMISSION":case "STARTING":case "SWITCHING":return Phase.CONNECTING;
   case "ACTIVE":return Phase.ON;
   case "STOPPING":return Phase.DISCONNECTING;
   default:return Phase.OFF;
  }
 }
 static boolean pending(Phase p){return p==Phase.CONNECTING||p==Phase.DISCONNECTING;}
 static String label(Phase p){switch(p){case CONNECTING:return "Подключение…";case ON:return "Отключить";case DISCONNECTING:return "Отключение…";default:return "Подключить";}}
 static float iconTop(float center,float radius,float icon,float gap,float textHeight){
  return center+radius*.04f-(icon+gap+textHeight)/2f;
 }
 private PowerMotionPolicy(){}
}
