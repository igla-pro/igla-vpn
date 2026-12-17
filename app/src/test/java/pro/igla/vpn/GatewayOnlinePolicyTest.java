package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
public class GatewayOnlinePolicyTest {
 private static final String E="ONLINE_EXCHANGE | httpsV4=true,httpsV6=true,dnsUdp=true,dnsTcp=true,httpsBytes=100";
 private static final String S="ONLINE_STOP | isolatedV4Blocked=true | isolatedV6Blocked=true | isolatedDnsBlocked=true";
 @Test public void strictVerdict(){assertTrue(GatewayOnlinePolicy.pass(E,E,S,S,true,true,true,""));assertFalse(GatewayOnlinePolicy.pass(E,E,S,S,true,true,false,""));assertFalse(GatewayOnlinePolicy.pass(E,E,S,S,true,false,true,""));assertFalse(GatewayOnlinePolicy.pass(E,E,S,S,false,true,true,""));assertFalse(GatewayOnlinePolicy.pass(E,E,S,S,true,true,true,"error"));assertFalse(GatewayOnlinePolicy.pass(E.replace("httpsV6=true","httpsV6=false"),E,S,S,true,true,true,""));assertFalse(GatewayOnlinePolicy.pass(E,E,S,S.replace("isolatedDnsBlocked=true","isolatedDnsBlocked=false"),true,true,true,""));assertNotEquals("EVIDENCE_COMPLETE",GatewayLivePolicy.currentBlocker());}
 @Test public void ipv4PartialIsNotFullPass(){String v4=E.replace("httpsV6=true","httpsV6=false");assertTrue(GatewayOnlinePolicy.ipv4Only(v4,v4,S,S,true,true,true,""));assertFalse(GatewayOnlinePolicy.pass(v4,v4,S,S,true,true,true,""));assertFalse(GatewayOnlinePolicy.ipv4Only(v4,v4,S,S,true,true,false,""));assertFalse(GatewayOnlinePolicy.ipv4Only(E,E,S,S,true,true,true,""));}
 @Test public void restrictedRequiresExplicitNegativeEvidence(){
  String r=E.replace("httpsV6=true","httpsV6=false")+",v6TlsVerified=false,v6UdpSent=true,v6UdpResponded=false";
  assertTrue(GatewayOnlinePolicy.ipv4Restricted(r,r,S,S,true,true,true,""));
  assertFalse(GatewayOnlinePolicy.ipv4Restricted(r.replace("v6UdpSent=true","v6UdpSent=false"),r,S,S,true,true,true,""));
  assertFalse(GatewayOnlinePolicy.ipv4Restricted(r.replace("v6TlsVerified=false","v6TlsVerified=true"),r,S,S,true,true,true,""));
  assertFalse(GatewayOnlinePolicy.ipv4Restricted(r.replace("v6UdpResponded=false","v6UdpResponded=true"),r,S,S,true,true,true,""));
  assertFalse(GatewayOnlinePolicy.ipv4Restricted(r,r,S,S,true,true,false,""));
 }
 @Test public void missingNotSuccess(){assertFalse(GatewayOnlinePolicy.exchange("ONLINE_EXCHANGE | httpsV4=true"));assertFalse(GatewayOnlinePolicy.stopped("ONLINE_STOP | isolatedV4Blocked=true"));assertFalse(GatewayOnlinePolicy.exchange(null));}
}
