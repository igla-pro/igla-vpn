package pro.igla.vpn;
/** The isolated online QA verdict never authorizes tethering. */
final class GatewayOnlinePolicy {
 static boolean exchange(String s){return exchange(s,true);}
 static boolean exchange(String s,boolean requireV6){
  if(s==null||!s.startsWith("ONLINE_EXCHANGE | "))return false;
  java.util.Set<String> fields=new java.util.HashSet<>(java.util.Arrays.asList(s.substring("ONLINE_EXCHANGE | ".length()).split(",")));
  return fields.contains("httpsV4=true")&&(!requireV6||fields.contains("httpsV6=true"))&&fields.contains("dnsUdp=true")&&fields.contains("dnsTcp=true");
 }
 static boolean stopped(String s){return s!=null&&s.startsWith("ONLINE_STOP | ")&&GatewayTunPolicy.fieldTrue(s,"isolatedV4Blocked")&&GatewayTunPolicy.fieldTrue(s,"isolatedV6Blocked")&&GatewayTunPolicy.fieldTrue(s,"isolatedDnsBlocked");}
 static boolean pass(String x,String s,String sx,String ss,boolean isolated,boolean stable,boolean clean,String error){return isolated&&stable&&clean&&"".equals(error)&&exchange(x)&&exchange(s)&&stopped(sx)&&stopped(ss);}
 static boolean ipv4Only(String x,String s,String sx,String ss,boolean isolated,boolean stable,boolean clean,String error){return isolated&&stable&&clean&&"".equals(error)&&exchange(x,false)&&exchange(s,false)&&stopped(sx)&&stopped(ss)&&(!exchange(x)||!exchange(s));}
 private GatewayOnlinePolicy(){}
}
