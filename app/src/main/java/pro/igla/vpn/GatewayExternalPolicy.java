package pro.igla.vpn;
import java.util.Arrays;
import java.nio.charset.StandardCharsets;
/** Experimental verdict only. Never a production admission or leak-proof claim. */
final class GatewayExternalPolicy {
 static final String CONTROL="198.51.100.42", SPEED_HOST="speed.cloudflare.com";
 static final int X_PORT=41601,S_PORT=41701,SIZE=262144;
 static boolean publicV4(String s){
  if(s==null||!s.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}"))return false;
  String[] p=s.split("\\.");int[] a=new int[4];for(int i=0;i<4;i++){a[i]=Integer.parseInt(p[i]);if(a[i]>255||!p[i].equals(Integer.toString(a[i])))return false;}
  return a[0]>0&&a[0]<224&&a[0]!=10&&a[0]!=127&&!(a[0]==100&&a[1]>=64&&a[1]<=127)&&!(a[0]==169&&a[1]==254)&&!(a[0]==172&&a[1]>=16&&a[1]<=31)&&!(a[0]==192&&(a[1]==168||a[1]==0||a[1]==2))&&!(a[0]==198&&(a[1]==18||a[1]==19||a[1]==51))&&!(a[0]==203&&a[1]==0&&a[2]==113);
 }
 static boolean egress(String direct,String expected,String client){return publicV4(direct)&&publicV4(expected)&&expected.equals(client)&&!expected.equals(direct);}
 // Only expose fixed categories and known exception tokens, not profile/server data.
 static String safeCode(String s){return s!=null&&s.matches("[A-Za-z0-9_]+(?::[A-Za-z0-9_]+){0,3}")&&s.length()<=100?s:"unknown";}
 static String safeFailure(Throwable t){
  if(t==null)return "unknown";String m=t.getMessage();
  if(m!=null)switch(m){
   case "Physical uplink or app state changed":return "PHYSICAL_UPLINK_OR_APP_STATE";
   case "VPN present":return "OTHER_VPN_PRESENT";
   case "Manual upstream lost":return "MANUAL_UPSTREAM_LOST";
   case "Manual cancelled":return "MANUAL_CANCELLED";
   case "Device diagnostic only":return "DEVICE_DIAGNOSTIC_REQUIRED";
   case "No mobile uplink":return "NO_MOBILE_UPLINK";
  }
  if(m!=null&&m.matches("(connect|network_bind|source_bind|tcp_connect|tls_handshake|http_request|http_response|egress_parse):[A-Za-z0-9]+(?::[A-Z_]+)?"))return m;
  if(m!=null&&m.matches("(?:EXTERNAL_TUN_LOAN_)?UPSTREAM_START_FAILED:[A-Za-z0-9_]+(?::[A-Za-z0-9_]+){0,2}")&&m.length()<=120)return m;
  if(m!=null&&m.matches("[A-Z][A-Z0-9_]{1,80}"))return m;
  return t.getClass().getSimpleName();
 }
 static boolean pairedProviders(String direct,String tunnel){return ("cloudflare".equals(direct)||"ipify".equals(direct))&&direct.equals(tunnel);}
 static String manualProof(String report){
  if(report==null||!report.startsWith("EXTERNAL_CORE_EGRESS | "))return "PROBE_FAILED";
  String direct=GatewayTunPolicy.field(report,"direct"),ip=GatewayTunPolicy.field(report,"ip");
  String dp=GatewayTunPolicy.field(report,"directProvider"),tp=GatewayTunPolicy.field(report,"tunnelProvider");
  if((dp!=null||tp!=null)&&!pairedProviders(dp,tp))return "EGRESS_PROVIDER_MISMATCH";
  if(!publicV4(direct)||!publicV4(ip))return "INVALID_IPV4";
  return direct.equals(ip)?"SAME_AS_OPERATOR":"DISTINCT_VPN_IP";
 }
 static boolean metrics(int mask,int down,int up,long downMs,long upMs,String v6){
  return mask==31&&down==SIZE&&up==SIZE&&downMs>0&&upMs>0&&downMs<=60000&&upMs<=60000&&("NO_ROUTE".equals(v6)||"NO_TLS_NO_DNS".equals(v6));
 }
 static boolean marker(byte[] b,int n,int port,String text){
  byte[] v=text.getBytes(StandardCharsets.US_ASCII);
  if(b==null||n>b.length||n<28||(b[0]&240)!=64||b[9]!=17)return false;
  int h=(b[0]&15)*4;if(h<20||h>60||n!=h+8+v.length||u16(b,2)!=n||(u16(b,6)&0x3fff)!=0||u16(b,h+2)!=port||u16(b,h+4)!=8+v.length)return false;
  if((b[16]&255)!=198||b[17]!=51||b[18]!=100||b[19]!=42)return false;
  for(int i=0;i<v.length;i++)if(b[h+8+i]!=v[i])return false;return true;
 }
 private static int u16(byte[] b,int o){return ((b[o]&255)<<8)|(b[o+1]&255);}
 static boolean pass(boolean selected,boolean stable,boolean both,boolean stopped,boolean cleaned,boolean physicalStable){return selected&&stable&&both&&stopped&&cleaned&&physicalStable;}
 private GatewayExternalPolicy(){}
}
