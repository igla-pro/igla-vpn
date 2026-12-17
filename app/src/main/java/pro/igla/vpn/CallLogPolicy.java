package pro.igla.vpn;
import java.util.*;
import java.util.regex.*;
/** User-consented local full log. No text masking or severity prefilter. */
final class CallLogPolicy {
 enum Level { WARNING, INFO, DEBUG }
 static final String[] FILTERS={"Все","Warning/Error","UDP","TCP/TLS","DNS","Routing/TUN"};
 private static final Pattern LINE=Pattern.compile("^\\s*(\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}\\.\\d{3})\\s+(\\d+)\\s+(\\d+)\\s+([VDIWEFAS])\\s+([^:]*): ?(.*)$");
 static final class Entry {
  final String time,pid,tid,level,tag,category,detail,original;
  Entry(String t,String p,String th,String l,String g,String c,String d,String raw){time=t;pid=p;tid=th;level=l;tag=g;category=c;detail=d;original=raw;}
  boolean matches(int f){return f==0||(f==1&&"WEFA".contains(level))||(f==2&&category.contains("UDP"))||(f==3&&category.contains("TCP"))||(f==4&&category.contains("DNS"))||(f==5&&category.contains("ROUTING"));}
  String line(){return original;}
 }
 static Entry parse(String line){
  Matcher m=LINE.matcher(line);if(!m.matches())return null;
  return new Entry(m.group(1),m.group(2),m.group(3),m.group(4),m.group(5).trim(),category(m.group(5)+" "+m.group(6)),m.group(6),line);
 }
 static String category(String raw){
  raw=raw.toLowerCase(Locale.ROOT);
  List<String> categories=new ArrayList<>();
  if(raw.contains("udp")||raw.contains("xudp")||raw.contains("quic"))categories.add("UDP");
  if(raw.contains("tcp")||raw.contains("tls")||raw.contains("handshake")||raw.contains("dial")||raw.contains("connection"))categories.add("TCP/TLS");
  if(raw.contains("dns")||raw.contains("resolve"))categories.add("DNS");
  if(raw.contains("routing")||raw.contains("dispatch")||raw.contains("tun")||raw.contains("packet"))categories.add("ROUTING/TUN");
  return categories.isEmpty()?"OTHER":String.join("+",categories);
 }
 private CallLogPolicy(){}
}
