package pro.igla.vpn;
import java.net.*;
import java.util.*;

/** Explicit private IPv4 subnet, never wildcard or VPN interface. */
final class ShareLan {
 final String name;final Inet4Address address;final int prefix;
 ShareLan(String name,Inet4Address address,int prefix){
  if(!eligible(name,address,prefix))throw new IllegalArgumentException("LAN address");
  this.name=name;this.address=address;this.prefix=prefix;
 }
 static boolean eligible(String name,InetAddress a,int prefix){
  if(!(a instanceof Inet4Address)||!a.isSiteLocalAddress()||prefix<16||prefix>30)return false;
  return !name.toLowerCase(Locale.ROOT).matches("^(lo|tun|tap|vpn|wg|ppp|dummy|ipsec|rmnet|ccmni|pdp|v4-rmnet|clat|sit|ip6tnl).*");
 }
 static List<ShareLan> list(){
  List<ShareLan> result=new ArrayList<>();
  try{
   Enumeration<NetworkInterface> all=NetworkInterface.getNetworkInterfaces();
   while(all!=null&&all.hasMoreElements()){
    NetworkInterface n=all.nextElement();
    if(!n.isUp()||n.isLoopback()||n.isPointToPoint())continue;
    for(InterfaceAddress a:n.getInterfaceAddresses())if(eligible(n.getName(),a.getAddress(),a.getNetworkPrefixLength()))
     result.add(new ShareLan(n.getName(),(Inet4Address)a.getAddress(),a.getNetworkPrefixLength()));
   }
  }catch(SocketException ignored){}
  result.sort(Comparator.comparing(ShareLan::label));return result;
 }
 String label(){return name+" · "+address.getHostAddress()+"/"+prefix;}
 boolean current(){for(ShareLan n:list())if(name.equals(n.name)&&address.equals(n.address)&&prefix==n.prefix)return true;return false;}
 boolean contains(InetAddress peer){
  if(!(peer instanceof Inet4Address))return false;
  byte[] a=address.getAddress(),b=peer.getAddress();
  int left=prefix;
  for(int i=0;i<4&&left>0;i++){int bits=Math.min(left,8),mask=(0xff<<(8-bits))&255;if((a[i]&mask)!=(b[i]&mask))return false;left-=bits;}
  return !peer.isAnyLocalAddress()&&!peer.isLoopbackAddress()&&!peer.isMulticastAddress();
 }
}
