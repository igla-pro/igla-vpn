package pro.igla.vpn;
import java.util.*;
import java.util.regex.*;
/** Export only explicitly allowlisted vocabulary; unknown tokens are never exported.
 * This intentionally trades verbatim messages for privacy, including unknown secret formats. */
final class CallLogPolicy {
 enum Level { WARNING, INFO, DEBUG }
 static final String[] FILTERS={"Все","Warning/Error","UDP","TCP/TLS","DNS","Routing/TUN"};
 private static final Set<String> WORDS=new HashSet<>(Arrays.asList(("warning warn error fatal info debug trace failed failure fail success succeeded unable cannot can could not no invalid unsupported unexpected missing found refused reset closed closing close connection connections connect connected connecting disconnected disconnect disconnecting established establish establishment timeout timed out deadline exceeded context canceled cancelled eof unexpected end of file broken pipe network unreachable host route routing router dispatch dispatcher dispatched dispatching outbound inbound proxy transport internet system tun packet packets tcp udp xudp tls handshake handshaking certificate verify verification dns resolver resolve resolved resolution lookup query response request read write reading writing send receive received sending receiving session sessions stream streams mux multiplex multiplexing vless vmess trojan shadowsocks socks reality vision quic http https websocket grpc xhttp freedom blackhole direct block blocked dropped drop rejected reject accepted accept access denied permission address family protocol version unsupported invalid malformed length mtu fragment fragmentation ipv4 ipv6 dial dialing dialer relay server client socket sockets bind bound listen listening authentication authorized unauthorized auth header status code remote local destination source target processing process io net connection reset by peer operation aborted already in use available unavailable no such resource temporarily retry retrying initialized started stopped start stop shutdown interface adapter routeonly sniff sniffing sniffed domain matched match rule rules default fallback detour loop detected handshake timeout no healthy upstream connection pool buffer full too many open files tls certificate expired unknown authority certificate validation peer mismatch bad record mac handshake failure context deadline exceeded i/o timeout software caused connection abort operation not permitted network is unreachable connection refused connection reset by peer failed to process outbound traffic failed to find an available destination failed to open connection failed to read response header failed to read request header failed to establish connection failed to dial websocket failed to transfer response payload authentication failed invalid user invalid request invalid response invalid command invalid packet invalid header invalid address unsupported network unsupported protocol connection ends ends with error connection has been closed connection is closed connection is not active connection was closed first packet packet encoding packet address packetaddr xray sing-box libbox iglaconnect iglacallqa xray_warning_enabled core_stopped").split(" ")));
 private static final Pattern LINE=Pattern.compile("^(\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}\\.\\d{3})\\s+\\d+\\s+\\d+\\s+([VDIWEF])\\s+[^:]{1,80}:\\s*(.*)$");
 private static final Pattern TOKEN=Pattern.compile("[A-Za-z][A-Za-z-]*|[^\\s]+");
 static final class Entry {
  final String time,level,category,detail;
  Entry(String t,String l,String c,String d){time=t;level=l;category=c;detail=d;}
  boolean matches(int f){return f==0||(f==1&&"WEF".contains(level))||(f==2&&category.contains("UDP"))||(f==3&&category.contains("TCP"))||(f==4&&category.contains("DNS"))||(f==5&&category.contains("ROUTING"));}
  String line(){return time+" "+level+" ["+category+"] "+detail;}
 }
 static Entry parse(String line){
  Matcher m=LINE.matcher(line);if(!m.matches())return null;
  String raw=m.group(3).toLowerCase(Locale.ROOT);
  // Only process network-related messages or actual warnings/errors; no raw tag or payload.
  String category=category(raw);String level=m.group(2);
  if(category.equals("OTHER")&&!"WEF".contains(level))return null;
  return new Entry(m.group(1),level,category,safe(raw));
 }
 static String category(String raw){
  List<String> categories=new ArrayList<>();
  if(raw.contains("udp")||raw.contains("xudp")||raw.contains("quic"))categories.add("UDP");
  if(raw.contains("tcp")||raw.contains("tls")||raw.contains("handshake")||raw.contains("dial")||raw.contains("connection"))categories.add("TCP/TLS");
  if(raw.contains("dns")||raw.contains("resolve"))categories.add("DNS");
  if(raw.contains("routing")||raw.contains("dispatch")||raw.contains("tun")||raw.contains("packet"))categories.add("ROUTING/TUN");
  return categories.isEmpty()?"OTHER":String.join("+",categories);
 }
 static String safe(String raw){
  if(raw.length()>4096)return "[скрыто: длинное сообщение]";
  // Strip whole whitespace-delimited tokens, including arbitrary credentials/URLs/IPs.
  StringBuilder out=new StringBuilder();boolean hidden=false;
  for(String token:raw.split("\\s+")){
   String w=token.replaceAll("^[\\[({,:;]+|[\\])},:;.!]+$","").toLowerCase(Locale.ROOT);
   // Do not split domain/URL/key strings into words. Only whole known vocabulary survives.
   if(WORDS.contains(w)){if(out.length()>0)out.append(' ');out.append(w);hidden=false;}
   else if(!hidden){if(out.length()>0)out.append(' ');out.append("[скрыто]");hidden=true;}
   if(out.length()>600){out.append(" …");break;}
  }
  return out.length()==0?"[скрыто]":out.toString();
 }
 private CallLogPolicy(){}
}
