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
 // Read-only pre-core observation of the exact nonce request. No packet contents logged.
 static boolean xrayRequest(byte[] packet,int n){
  if(!GatewayFixturePacket.matches(packet,n))return false;
  int h=(packet[0]&15)*4,ipLen=((packet[2]&255)<<8)|(packet[3]&255);
  int fragment=((packet[6]&255)<<8)|(packet[7]&255);
  int udpLen=((packet[h+4]&255)<<8)|(packet[h+5]&255);
  if((fragment&0x3fff)!=0||ipLen!=n||udpLen!=52||n!=h+udpLen||packet[h+19]!=':')return false;
  for(int i=h+20;i<n;i++){int v=packet[i]&255;if(!((v>='0'&&v<='9')||(v>='a'&&v<='f')))return false;}
  return true;
 }
 // A missing, ambiguous or malformed value must never be interpreted as OFF.
 static String binarySetting(String text){
  if(text==null)return "UNVERIFIED";
  String value=text.trim();
  return "0".equals(value)||"1".equals(value)?value:"UNVERIFIED";
 }
 // The sole manual downstream may be visible as a Wi-Fi NetworkAgent.
 // Do not allow another Wi-Fi network, an active/default network, or any unknown property.
 static boolean localAp(boolean oneAp,String iface,boolean wifiOnly,boolean notVpn,boolean internet,boolean active,
                        int defaultRoutes,int gatewayRoutes,int dnsCount,int addressCount,boolean allLocal,boolean noStacked){
  return oneAp&&"ap0".equals(iface)&&wifiOnly&&notVpn&&!internet&&!active
    &&defaultRoutes==0&&gatewayRoutes==0&&dnsCount==0&&addressCount>0&&allLocal&&noStacked;
 }
 // Only directly connected RFC1918, IPv4 link-local, IPv6 ULA/link-local prefixes.
 static boolean localPrefix(byte[] a,int bits){
  if(a==null)return false;
  if(a.length==4){
   int x=a[0]&255,y=a[1]&255;
   return bits<=32&&((bits>=8&&x==10)||(bits>=12&&x==172&&(y&240)==16)
      ||(bits>=16&&x==192&&y==168)||(bits>=16&&x==169&&y==254));
  }
  if(a.length==16){int x=a[0]&255,y=a[1]&255;return bits<=128&&((bits>=7&&(x&254)==252)||(bits>=10&&x==254&&(y&192)==128));}
  return false;
 }
 private GatewayOfflinePolicy(){}
}
