package pro.igla.vpn;

/** Independent release gate: offline fixture evidence is never a VPN-sharing or kill-switch PASS. */
final class GatewayOfflinePolicy {
 static boolean enabled(){return BuildConfig.QA_GATEWAY_OFFLINE_UPSTREAM&&GatewayCoreQaPolicy.deviceAllowed();}
 static boolean eligible(boolean airplane,boolean wifiStaOff,boolean bluetoothOff,boolean noForeignNetworks,boolean routesSafe,boolean oneClient,boolean ownedAp){
  return airplane&&wifiStaOff&&bluetoothOff&&noForeignNetworks&&routesSafe&&oneClient&&ownedAp;
 }
 static boolean cleanup(boolean mutated,boolean stopped,boolean reset,boolean leaseReleased,boolean netGone,boolean fdClosed,boolean ifaceGone,boolean callbackClosed){
  return (!mutated||(stopped&&reset))&&leaseReleased&&netGone&&fdClosed&&ifaceGone&&callbackClosed;
 }
 static boolean matches(byte[] packet,int n){
  if(!GatewayFixturePacket.matches(packet,n))return false;
  int h=(packet[0]&15)*4;
  int ipLen=((packet[2]&255)<<8)|(packet[3]&255);
  int fragment=((packet[6]&255)<<8)|(packet[7]&255);
  int udpLen=((packet[h+4]&255)<<8)|(packet[h+5]&255);
  return (fragment&0x3fff)==0&&ipLen==n&&udpLen==19&&n==h+udpLen;
 }
 // A missing, ambiguous or malformed value must never be interpreted as OFF.
 static String binarySetting(String text){
  if(text==null)return "UNVERIFIED";
  String value=text.trim();
  return "0".equals(value)||"1".equals(value)?value:"UNVERIFIED";
 }
 private GatewayOfflinePolicy(){}
}
