package pro.igla.vpn;
/** Best-effort downstream protection, never a system firewall or fail-closed proof. */
final class GatewayProtectionPolicy {
 static final int OFF=0,STOP=1,RECOVER=2;
 static final int MAX_RETRIES=2,MAX_FAILURES=2;
 static final long PROBE_INTERVAL_MS=15000,RETRY_DELAY_MS=2000;
 static boolean valid(int mode){return mode>=OFF&&mode<=RECOVER;}
 static boolean protectedMode(int mode){return mode==STOP||mode==RECOVER;}
 static boolean verified(String verdict){return "DISTINCT_VPN_IP".equals(verdict);}
 static boolean retry(int mode,int attempts,boolean stopped){return mode==RECOVER&&!stopped&&attempts<MAX_RETRIES;}
 static boolean failed(int mode,int failures,boolean initial){return protectedMode(mode)&&(initial?failures>0:failures>=MAX_FAILURES);}
 static int nextFailures(int previous,String verdict){return verified(verdict)?0:Math.min(MAX_FAILURES,previous+1);}
 static String name(int mode){return mode==STOP?"EMERGENCY_STOP":mode==RECOVER?"AUTO_RECOVER":"OFF";}
 private GatewayProtectionPolicy(){}
}
