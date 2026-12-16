package pro.igla.vpn;
import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;
public class GatewaySystemSnapshotTest {
 private final Set<String> ifaces=new HashSet<>(Arrays.asList("wlan0","ap0","ccmni0"));
 @Test public void strictPreferenceNoHistoricalLog(){
  assertEquals("true",GatewaySystemSnapshot.preference("Tethering:\n mPreferTestNetworks = true\n Log:\n mPreferTestNetworks=false"));
  assertEquals("unknown",GatewaySystemSnapshot.preference("Log:\n preferTestNetworks=true"));
  assertEquals("unknown",GatewaySystemSnapshot.preference("mPreferTestNetworks=true\npreferTestNetworks=false"));
  assertEquals("unknown",GatewaySystemSnapshot.preference("setting setPreferTestNetworks(true)"));
 }
 @Test public void tetherTopology(){
  assertEquals("ccmni0",GatewaySystemSnapshot.tetherUpstream("Current upstream interface(s): InterfaceSet{ifnames=[ccmni0]}\nLog:\n",ifaces));
  assertEquals("none",GatewaySystemSnapshot.tetherUpstream("Current upstream interface(s): null",ifaces));
  assertEquals("unknown",GatewaySystemSnapshot.tetherUpstream("Current upstream interface(s): [ccmni00]",ifaces));
  assertEquals("ap0",GatewaySystemSnapshot.downstream("ap0 - TetheredState - lastError = 0\nLog:\nwlan0 - TetheredState",ifaces));
 }
 @Test public void exactNetworkAndNoPrivateData(){
  String sample="NetworkAgentInfo{network{16} lp{{InterfaceName: wlan0 LinkAddresses: [10.0.0.2/24]}} nc{Transports: WIFI Capabilities: INTERNET}}\nNetworkAgentInfo{network{162} lp{{InterfaceName: ccmni0}} nc{Transports: CELLULAR Capabilities: INTERNET}}";
  assertEquals("dumpNetworkType=CELLULAR | dumpNetworkIface=ccmni0",GatewaySystemSnapshot.network(sample,"162",ifaces));
  assertEquals("dumpNetworkType=unknown | dumpNetworkIface=unknown",GatewaySystemSnapshot.network(sample,"2",ifaces));
  String routes=GatewaySystemSnapshot.routeSummary("default via 10.0.0.1 dev wlan0 table wlan0\n10.0.0.0/24 dev wlan0\nunreachable default table 999","v4",ifaces);
  assertEquals("v4Routes=3 | v4DefaultRoutes=1 | v4DefaultIfaces=wlan0 | v4BlockedRoutes=1",routes);
  assertFalse(routes.contains("10.0.0"));
  assertEquals("v4Rules=2 | v4LookupRules=1 | v4IngressIfaces=ap0 | v4BlockedRules=1",GatewaySystemSnapshot.ruleSummary("12000: from all iif ap0 lookup 1000\n32000: from all unreachable","v4",ifaces));
 }
}
