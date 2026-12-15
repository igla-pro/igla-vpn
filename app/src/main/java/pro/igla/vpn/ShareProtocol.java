package pro.igla.vpn;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

final class ShareProtocol {
 private ShareProtocol(){}
 static String basic(String u,String p){return Base64.getEncoder().encodeToString((u+":"+p).getBytes(StandardCharsets.UTF_8));}
 static boolean equal(String a,String b){return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8),b.getBytes(StandardCharsets.UTF_8));}
 static void write(OutputStream out,String s)throws IOException{out.write(s.getBytes(StandardCharsets.US_ASCII));out.flush();}
 static int read(InputStream in)throws IOException{int n=in.read();if(n<0)throw new EOFException();return n;}
 static byte[] bytes(InputStream in,int n)throws IOException{byte[] b=new byte[n];new DataInputStream(in).readFully(b);return b;}
 static String header(InputStream in)throws IOException{
  ByteArrayOutputStream b=new ByteArrayOutputStream();int end=0;
  while(b.size()<8192){
   int c=read(in);if(c==0||c>127)throw new IOException("Invalid header");b.write(c);
   if((end==0||end==2)&&c==13)end++;
   else if((end==1||end==3)&&c==10){end++;if(end==4)return b.toString("US-ASCII");}
   else end=c==13?1:0;
  }
  throw new IOException("Header too large");
 }
 static String authority(String host,int port)throws IOException{
  if(port<1||port>65535||host.isEmpty()||host.length()>253)throw new IOException("Invalid target");
  if(host.contains(":")){
   if(!host.matches("[0-9a-fA-F:.]+"))throw new IOException("Invalid IPv6");
   try{if(!(InetAddress.getByName(host) instanceof Inet6Address))throw new IOException("Invalid IPv6");}catch(UnknownHostException e){throw new IOException("Invalid IPv6");}
   return "["+host+"]:"+port;
  }
  if(!host.matches("[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*")||host.equalsIgnoreCase("localhost")||host.endsWith(".local"))
   throw new IOException("Invalid target");
  return host+":"+port;
 }
 static String parseAuthority(String target)throws IOException{
  int i=target.lastIndexOf(':');if(i<1)throw new IOException("Missing port");
  String h=target.substring(0,i);
  if(h.startsWith("[")&&h.endsWith("]"))h=h.substring(1,h.length()-1);
  else if(h.contains(":"))throw new IOException("IPv6 brackets required");
  String p=target.substring(i+1);if(!p.matches("[0-9]{1,5}"))throw new IOException("Invalid port");
  return authority(h,Integer.parseInt(p));
 }
 static String http(InputStream in,OutputStream out,String user,String pass)throws IOException{
  String[] lines=header(in).split("\r\n");String[] first=lines[0].split(" ",-1);
  String auth=null;
  for(int i=1;i<lines.length;i++){
   int colon=lines[i].indexOf(':');if(colon<1||Character.isWhitespace(lines[i].charAt(0)))throw new IOException("Invalid header");
   if(lines[i].substring(0,colon).equalsIgnoreCase("Proxy-Authorization")){
    if(auth!=null)throw new IOException("Duplicate authorization");auth=lines[i].substring(colon+1).trim();
   }
  }
  if(auth==null||!auth.regionMatches(true,0,"Basic ",0,6)||!equal(auth.substring(6),basic(user,pass))){
   write(out,"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"igLA LAN\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");throw new IOException("Authentication");
  }
  if(first.length!=3||!"CONNECT".equals(first[0])||!first[2].matches("HTTP/1\\.[01]")){
   write(out,"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");throw new IOException("CONNECT only");
  }
  return parseAuthority(first[1]);
 }
 static final class Request {
  final int command,port;final String host;
  Request(int command,String host,int port){this.command=command;this.host=host;this.port=port;}
  String target()throws IOException{return authority(host,port);}
 }
 static String socks(InputStream in,OutputStream out,String user,String pass)throws IOException{return socksRequest(in,out,user,pass,false).target();}
 static Request socksRequest(InputStream in,OutputStream out,String user,String pass,boolean udp)throws IOException{
  if(read(in)!=5)throw new IOException("SOCKS version");
  int n=read(in);boolean method=false;for(byte b:bytes(in,n))if(b==2)method=true;
  out.write(new byte[]{5,(byte)(method?2:255)});out.flush();if(!method)throw new IOException("Authentication required");
  if(read(in)!=1)throw new IOException("Auth version");
  String u=new String(bytes(in,read(in)),StandardCharsets.UTF_8),p=new String(bytes(in,read(in)),StandardCharsets.UTF_8);
  boolean ok=equal(u,user)&equal(p,pass);
  out.write(new byte[]{1,(byte)(ok?0:1)});out.flush();if(!ok)throw new IOException("Authentication");
  if(read(in)!=5)throw new IOException("SOCKS version");
  int cmd=read(in),reserved=read(in),atyp=read(in);
  // Consume the complete bounded request before rejecting a disabled command.
  // Otherwise unread TCP bytes can reset the socket and discard the REP reply.
  String host;
  if(atyp==1)host=InetAddress.getByAddress(bytes(in,4)).getHostAddress();
  else if(atyp==4)host=InetAddress.getByAddress(bytes(in,16)).getHostAddress();
  else if(atyp==3)host=new String(bytes(in,read(in)),StandardCharsets.US_ASCII);
  else{reply(out,false,8);throw new IOException("Address type");}
  int port=(read(in)<<8)|read(in);
  if((cmd!=1&&!(udp&&cmd==3))||reserved!=0){reply(out,false,7);throw new IOException("Unsupported SOCKS command");}
  if(cmd==1)authority(host,port);else if(atyp!=1){reply(out,false,8);throw new IOException("IPv4 LAN association required");}return new Request(cmd,host,port);
 }
 static void relayReply(OutputStream out,Inet4Address address,int port)throws IOException{
  out.write(new byte[]{5,0,0,1});out.write(address.getAddress());out.write(port>>8);out.write(port&255);out.flush();
 }
 // Validate SOCKS UDP RSV, FRAG, destination and payload without resolving names.
 static boolean validDatagram(byte[] data,int length){
  if(length<8||length>16384)return false;
  try{
   InputStream in=new ByteArrayInputStream(data,0,length);
   if(read(in)!=0||read(in)!=0||read(in)!=0)return false;
   int atyp=read(in);String host;
   if(atyp==1)host=InetAddress.getByAddress(bytes(in,4)).getHostAddress();
   else if(atyp==4)host=InetAddress.getByAddress(bytes(in,16)).getHostAddress();
   else if(atyp==3)host=new String(bytes(in,read(in)),StandardCharsets.US_ASCII);
   else return false;
   authority(host,(read(in)<<8)|read(in));return in.available()>0;
  }catch(IOException|RuntimeException bad){return false;}
 }
 static void reply(OutputStream out,boolean ok,int error)throws IOException{out.write(new byte[]{5,(byte)(ok?0:error),0,1,0,0,0,0,0,0});out.flush();}
}
