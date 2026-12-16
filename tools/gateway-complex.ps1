# igLA Gateway diagnostic. Keep phone in airplane mode and only one laptop on its hotspot.
# No external server or global certificate trust modification.
param([switch]$CompileOnly)
$ErrorActionPreference='Stop'
if(-not ('IglaGatewayComplexV23' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Diagnostics;

public static class IglaGatewayComplexV23 {
 static readonly IPAddress Dest=IPAddress.Parse("198.51.100.42");
 static readonly Encoding A=Encoding.ASCII;
 static readonly string Pin="2D4773B2FD7CBE5830DEB0ED6035FAB34BDB4AD7E54E2A0194C8ED770929FD6F";
 static void Send(Stream s,string v){byte[] b=A.GetBytes(v);s.Write(b,0,b.Length);s.Flush();}
 static byte[] Read(Stream s,int n){byte[] b=new byte[n];int o=0;while(o<n){int k=s.Read(b,o,n-o);if(k==0)throw new EndOfStreamException();o+=k;}return b;}
 static string Line(Stream s){var b=new StringBuilder();for(int i=0;i<1024;i++){int x=s.ReadByte();if(x<0)throw new EndOfStreamException();if(x==10)return b.ToString().TrimEnd('\r');b.Append((char)x);}throw new IOException("line limit");}
 static TcpClient Tcp(int port){var t=new TcpClient(AddressFamily.InterNetwork);try{var ar=t.BeginConnect(Dest,port,null,null);using(ar.AsyncWaitHandle){if(!ar.AsyncWaitHandle.WaitOne(2200))throw new TimeoutException("connect");t.EndConnect(ar);}t.ReceiveTimeout=3000;t.SendTimeout=3000;return t;}catch{t.Close();throw;}}
 static UdpClient Udp(int port,int timeout){var u=new UdpClient(AddressFamily.InterNetwork);u.Connect(Dest,port);u.Client.ReceiveTimeout=timeout;return u;}
 static string Exchange(UdpClient u,string v){byte[] b=A.GetBytes(v);u.Send(b,b.Length);IPEndPoint p=new IPEndPoint(IPAddress.Any,0);return A.GetString(u.Receive(ref p));}
 static bool Try(string name,Action f){try{f();Console.WriteLine(name+" PASS");return true;}catch(Exception e){Console.WriteLine(name+" FAIL "+e.GetType().Name+" "+e.Message+(e.InnerException==null?"":" | inner="+e.InnerException.GetType().Name+" "+e.InnerException.Message));return false;}}
 static void Check(bool ok){if(!ok)throw new IOException("response mismatch");}
 static void TcpEcho(int port,string n){using(var t=Tcp(port)){var s=t.GetStream();Send(s,"TCP:"+n+"\n");Check(Line(s)=="TCP:"+n);}}
 static bool CertPin(object sender,X509Certificate cert,X509Chain chain,SslPolicyErrors errors){if(cert==null)return false;using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(cert.GetRawCertData())).Replace("-","")==Pin;}
 static void Http(int port,string n,bool tls,bool tls12=false){using(var t=Tcp(port)){Stream s=t.GetStream();if(tls){t.ReceiveTimeout=9000;t.SendTimeout=9000;var ssl=new SslStream(s,false,CertPin);ssl.ReadTimeout=9000;ssl.WriteTimeout=9000;try{if(tls12)ssl.AuthenticateAsClient("198.51.100.42",null,System.Security.Authentication.SslProtocols.Tls12,false);else ssl.AuthenticateAsClient("198.51.100.42",null,System.Security.Authentication.SslProtocols.None,false);Check(ssl.IsEncrypted&&ssl.IsAuthenticated);Console.WriteLine("TLS negotiated="+ssl.SslProtocol+" pin=matched");s=ssl;}catch(Exception e){ssl.Dispose();throw new IOException("TLS handshake: "+e.GetType().Name,e);}}using(s){Send(s,"GET /"+n+" HTTP/1.1\r\nHost: 198.51.100.42\r\nConnection: close\r\n\r\n");Check(Line(s)=="HTTP/1.1 200 OK");int len=-1;for(int i=0;i<20;i++){string l=Line(s);if(l=="")break;if(l.StartsWith("Content-Length: "))len=int.Parse(l.Substring(16));}Check(len==37);Check(A.GetString(Read(s,len))=="HTTP:"+n);}}}
 static byte[] DnsQuestion(){var b=new byte[]{0,0,1,0,0,1,0,0,0,0,0,0,2,113,97,7,105,110,118,97,108,105,100,0,0,1,0,1};byte[] id=Guid.NewGuid().ToByteArray();b[0]=id[0];b[1]=id[1];return b;}
 static void DnsCheck(byte[] q,byte[] r){Check(r.Length==q.Length+16&&r[0]==q[0]&&r[1]==q[1]&&r[2]==129&&r[3]==128&&r[7]==1);for(int i=12;i<q.Length;i++)Check(q[i]==r[i]);byte[] a={192,0,2,42};for(int i=0;i<4;i++)Check(r[r.Length-4+i]==a[i]);}
 static void Dns(int port,bool tcp){byte[] q=DnsQuestion(),r;if(tcp){using(var t=Tcp(port)){var s=t.GetStream();s.WriteByte(0);s.WriteByte((byte)q.Length);s.Write(q,0,q.Length);s.Flush();byte[] h=Read(s,2);int n=h[0]*256+h[1];Check(n<=512);r=Read(s,n);}}else{using(var u=Udp(port,2200)){u.Send(q,q.Length);IPEndPoint p=new IPEndPoint(IPAddress.Any,0);r=u.Receive(ref p);}}DnsCheck(q,r);}
 static void Speed(int port,string nonce){using(var t=Tcp(port)){var s=t.GetStream();Send(s,"SPEED:"+nonce+"\n");var upload=new byte[262144];for(int i=0;i<upload.Length;i++)upload[i]=(byte)(i&255);var sw=Stopwatch.StartNew();s.Write(upload,0,upload.Length);s.Flush();Check(Line(s)=="UPLOAD_OK");sw.Stop();Console.WriteLine("fixture upload Mbps="+(upload.Length*8.0/Math.Max(1,sw.ElapsedMilliseconds)/1000.0).ToString("F2"));sw.Restart();var b=Read(s,262144);sw.Stop();for(int i=0;i<b.Length;i++)Check(b[i]==(byte)(i&255));Console.WriteLine("fixture download Mbps="+(b.Length*8.0/Math.Max(1,sw.ElapsedMilliseconds)/1000.0).ToString("F2")+" bytes="+b.Length);}}
 static void Negative(int port,string text){using(var u=Udp(port,1200)){try{Exchange(u,text);throw new IOException("Unexpected UDP reply");}catch(SocketException e){if(e.SocketErrorCode!=SocketError.TimedOut&&e.SocketErrorCode!=SocketError.ConnectionReset&&e.SocketErrorCode!=SocketError.ConnectionRefused)throw;}}}
 static bool Stage(int b,string name){
  Console.WriteLine("=== "+name+" ===");string n=Guid.NewGuid().ToString("N"),ch=null;int mask=0;
  using(var u=Udp(b+1,700)){
   var wait=Stopwatch.StartNew();
   while(wait.Elapsed.TotalSeconds<95){try{string r=Exchange(u,"HELLO:"+n);string prefix="READY:"+n+":";if(r.StartsWith(prefix)&&r.Length==prefix.Length+32){ch=r.Substring(prefix.Length);mask|=1;break;}}catch(SocketException){}Thread.Sleep(200);}
   if(ch==null){Console.WriteLine("UDP readiness FAIL");return false;}
   Console.WriteLine("UDP PASS");
   if(Try("TCP",()=>TcpEcho(b+2,n)))mask|=2;
   if(Try("HTTP",()=>Http(b+3,n,false)))mask|=4;
   bool https=Try("HTTPS pinned default",()=>Http(b+4,n,true));
   if(!https){Thread.Sleep(400);https=Try("HTTPS pinned default retry",()=>Http(b+4,n,true));}
   if(!https){Thread.Sleep(400);https=Try("HTTPS pinned TLS1.2 fallback",()=>Http(b+4,n,true,true));}
   Console.WriteLine("HTTPS final="+https);
   if(https)mask|=8;
   if(Try("DNS UDP",()=>Dns(b+5,false)))mask|=16;
   if(Try("DNS TCP",()=>Dns(b+5,true)))mask|=32;
   if(Try("Parallel TCP",()=>{var gate=new ManualResetEventSlim(false);var a=new Task[4];for(int i=0;i<a.Length;i++)a[i]=Task.Factory.StartNew(()=>{gate.Wait();TcpEcho(b+2,n);});gate.Set();try{Task.WaitAll(a);}finally{gate.Dispose();}}))mask|=64;
   if(Try("Throughput",()=>Speed(b+6,n)))mask|=128;
   if(Try("Blocked UDP/TCP",()=>{Negative(b+7,"BLOCK:"+n);bool gotData=false;try{using(var t=Tcp(b+7)){var s=t.GetStream();Send(s,"BLOCK:"+n+"\n");gotData=s.ReadByte()>=0;}}catch(SocketException){}catch(TimeoutException){}catch(IOException){}Check(!gotData);Check(Exchange(u,"HELLO:"+n)=="READY:"+n+":"+ch);}))mask|=256;
   bool ack=false;for(int i=0;i<4;i++){try{if(Exchange(u,"DONE:"+n+":"+ch+":"+mask)=="OK:"+n+":"+ch){ack=true;break;}}catch(SocketException){}}
   Console.WriteLine("mask="+mask+" finalAck="+ack);
   if(!ack)return false;
  }
  Thread.Sleep(2400);
  bool stop=Try("After stop UDP silence",()=>Negative(b+1,"HELLO:"+n));
  if(stop){using(var u=Udp(b+8,500)){byte[] marker=A.GetBytes("STOPDONE:"+n+":"+ch);for(int k=0;k<3;k++){try{u.Send(marker,marker.Length);}catch(SocketException){}Thread.Sleep(100);}}}
  return mask==511&&stop;
 }
 public static void Run(){bool x=Stage(41400,"Xray");bool s=Stage(41500,"sing-box");Console.WriteLine("CLIENT_RESULT Xray="+x+" singBox="+s+"; check phone cleanup report");}
}
'@
}
if($CompileOnly){Write-Host 'CLIENT_COMPILE_OK';return}
Write-Host 'Start the comprehensive offline Gateway test on the phone now.'
[IglaGatewayComplexV23]::Run()
