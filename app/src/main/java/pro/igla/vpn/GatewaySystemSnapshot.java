package pro.igla.vpn;

import java.util.*;
import java.util.regex.*;

/** Parse only a small allowlist of topology fields. Never return raw dumps,
 * IP addresses, MACs, SSIDs, package lists, routing marks or client identities. */
final class GatewaySystemSnapshot {
 static final String UNKNOWN="unknown";
 private static final Pattern PREF=Pattern.compile("(?i)^\\s*(?:mPreferTestNetworks|preferTestNetworks)\\s*[:=]\\s*(true|false)\\s*$");
 private static final Pattern UP=Pattern.compile("(?i)^\\s*Current upstream interface\\(s\\):\\s*(.*?)\\s*$");
 private static final Pattern DEV=Pattern.compile("(?:^|\\s)dev\\s+([A-Za-z][A-Za-z0-9_-]{0,14})(?=\\s|$)");
 private static final Pattern IIF=Pattern.compile("(?:^|\\s)iif\\s+([A-Za-z][A-Za-z0-9_-]{0,14})(?=\\s|$)");
 private static final Pattern TETHERED=Pattern.compile("^\\s*([A-Za-z][A-Za-z0-9_-]{0,14})\\s+-\\s+TetheredState(?:\\s|$)");
 private static final Pattern NETWORK=Pattern.compile("\\bnetwork\\{(\\d{1,9})\\}");
 private static final Pattern IFACE=Pattern.compile("\\bInterfaceName:\\s*([A-Za-z][A-Za-z0-9_-]{0,14})(?=\\s|[},]|$)");
 private static final Pattern TRANSPORT=Pattern.compile("\\bTransports:\\s*([A-Z_]+(?:\\|[A-Z_]+)*)");
 static String safeNetId(String s){return s!=null&&s.matches("[0-9]{1,9}")?s:UNKNOWN;}
 static String safeIface(String s){return s!=null&&s.matches("[A-Za-z][A-Za-z0-9_-]{0,14}")?s:UNKNOWN;}
 static String join(Collection<String> x){return x.isEmpty()?"none":String.join(",",new TreeSet<>(x));}
 static String preference(String dump){
  Set<String> states=new HashSet<>();
  for(String line:dump.split("\\r?\\n")){
   if(line.trim().equalsIgnoreCase("Log:"))break;
   Matcher m=PREF.matcher(line);if(m.matches())states.add(m.group(1).toLowerCase(Locale.ROOT));
  }
  return states.size()==1?states.iterator().next():UNKNOWN;
 }
 static String tetherUpstream(String dump,Set<String> ifaces){
  for(String line:dump.split("\\r?\\n")){
   if(line.trim().equalsIgnoreCase("Log:"))break;
   Matcher m=UP.matcher(line);if(!m.matches())continue;
   String val=m.group(1).trim();
   if(val.equalsIgnoreCase("null")||val.equals("[]")||val.equalsIgnoreCase("none"))return "none";
   Set<String> found=new TreeSet<>();
   for(String iface:ifaces)if(!UNKNOWN.equals(safeIface(iface))&&Pattern.compile("(?<![A-Za-z0-9_-])"+Pattern.quote(iface)+"(?![A-Za-z0-9_-])").matcher(val).find())found.add(iface);
   return found.isEmpty()?UNKNOWN:join(found);
  }
  return UNKNOWN;
 }
 static String downstream(String dump,Set<String> ifaces){
  Set<String> found=new TreeSet<>();
  for(String line:dump.split("\\r?\\n")){
   if(line.trim().equalsIgnoreCase("Log:"))break;
   Matcher m=TETHERED.matcher(line);if(m.find()&&ifaces.contains(m.group(1)))found.add(m.group(1));
  }
  return join(found);
 }
 static String network(String dump,String id,Set<String> ifaces){
  if(UNKNOWN.equals(safeNetId(id)))return "dumpNetworkType=unknown | dumpNetworkIface=unknown";
  Set<String> types=new TreeSet<>(),names=new TreeSet<>();
  for(String line:dump.split("\\r?\\n")){
   // Only exact NetworkAgentInfo row, never match an unrelated request or log.
   if(!line.contains("NetworkAgentInfo{"))continue;
   Matcher n=NETWORK.matcher(line);if(!n.find()||!id.equals(n.group(1)))continue;
   Matcher i=IFACE.matcher(line);if(i.find()&&ifaces.contains(i.group(1)))names.add(i.group(1));
   Matcher t=TRANSPORT.matcher(line);if(t.find())for(String v:t.group(1).split("\\|"))if(Arrays.asList("CELLULAR","WIFI","BLUETOOTH","ETHERNET","VPN","WIFI_AWARE","LOWPAN","TEST","USB","SATELLITE","THREAD").contains(v))types.add(v);
  }
  return "dumpNetworkType="+(types.isEmpty()?UNKNOWN:join(types))+" | dumpNetworkIface="+(names.size()==1?names.iterator().next():UNKNOWN);
 }
 static String routeSummary(String text,String family,Set<String> ifaces){
  int count=0,defaults=0,blocked=0;Set<String> devs=new TreeSet<>();
  for(String line:text.split("\\r?\\n")){
   String s=line.trim();if(s.isEmpty()||s.startsWith("nexthop "))continue;count++;
   if(s.matches("^(unreachable|blackhole|prohibit)(?:\\s.*)?$"))blocked++;
   if(s.equals("default")||s.startsWith("default ")){defaults++;Matcher m=DEV.matcher(s);if(m.find()&&ifaces.contains(m.group(1)))devs.add(m.group(1));}
  }
  return family+"Routes="+count+" | "+family+"DefaultRoutes="+defaults+" | "+family+"DefaultIfaces="+join(devs)+" | "+family+"BlockedRoutes="+blocked;
 }
 static String ruleSummary(String text,String family,Set<String> ifaces){
  int count=0,lookup=0,blocked=0;Set<String> in=new TreeSet<>();
  for(String line:text.split("\\r?\\n")){
   String s=line.trim();if(!s.matches("^\\d+:.*"))continue;count++;
   if(s.matches(".*\\blookup\\s+\\S+.*"))lookup++;
   if(s.matches(".*\\b(unreachable|blackhole|prohibit)\\b.*"))blocked++;
   Matcher m=IIF.matcher(s);if(m.find()&&ifaces.contains(m.group(1)))in.add(m.group(1));
  }
  return family+"Rules="+count+" | "+family+"LookupRules="+lookup+" | "+family+"IngressIfaces="+join(in)+" | "+family+"BlockedRules="+blocked;
 }
 static boolean offlineDefaults(String text,String owned){
  for(String line:text.split("\\r?\\n")){
   String s=line.trim();
   if(s.matches("^(unreachable|blackhole|prohibit|throw)\\s+default(?:\\s.*)?$"))continue;
   if(s.equals("default")||s.startsWith("default ")){
    Matcher m=DEV.matcher(s);
    if(!m.find())return false;
    String dev=m.group(1);
    if(!"dummy0".equals(dev)&&!(owned!=null&&owned.equals(dev)&&GatewayTunPolicy.testInterface(owned)))return false;
    if(m.find()||s.contains("nexthop"))return false;
   }
  }
  return true;
 }
 private GatewaySystemSnapshot(){}
}
