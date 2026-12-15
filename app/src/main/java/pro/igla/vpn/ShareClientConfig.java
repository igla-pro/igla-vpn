package pro.igla.vpn;
final class ShareClientConfig {
 private ShareClientConfig(){}
 private static String address(String ip,int port){
  if(ip==null||!ip.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")||port<1024||port>65535)throw new IllegalArgumentException("Invalid LAN endpoint");
  for(String octet:ip.split("\\."))if(Integer.parseInt(octet)>255)throw new IllegalArgumentException("Invalid IPv4");
  return ip+":"+port;
 }
 static String endpoint(String ip,int port){return "socks5://"+address(ip,port);}
 static String pac(String ip,int port){return "function FindProxyForURL(url, host) { return \"PROXY "+address(ip,port)+"\"; }\n";}
}
