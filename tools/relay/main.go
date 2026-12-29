// Authenticated TCP relay: fixed target v1 or explicitly enabled encrypted local proxy v2.
package main

import (
 "bytes"
 "crypto/hmac"
 "crypto/aes"
 "crypto/cipher"
 "crypto/rand"
 "context"
 "strconv"
 "crypto/sha256"
 "encoding/base32"
 "encoding/base64"
 "encoding/binary"
 "encoding/hex"
 "encoding/xml"
 "net/url"
 "regexp"
 "errors"
 "flag"
 "fmt"
 "io"
 "log"
 "net"
 "net/http"
 "net/netip"
 "os"
 "strings"
 "sync"
 "time"
)

const header=22
const macSize=16
const nonceSize=12
const maxData=8192
const dnsData=128
const icmpData=1350
const dnsUDPMax=1500
const maxSessions=512
const ttl=4*time.Minute
const idle=45*time.Second

type session struct {
 mu sync.Mutex
 conn net.Conn
 seq uint32
 lastReq,lastResp []byte
 expires time.Time
 closed bool
 destination []byte
 udp bool
 udpOverDNS bool
 udpUpload,udpDownload []byte
 window *turnWindow
 turnCapable bool
}
type relay struct {
 key []byte
 target string
 proxy bool
 ports map[string]bool
 udpPorts map[string]bool
 udpDNS bool
 mu sync.Mutex
 sessions map[string]*session
}
func (r *relay) sign(direction byte, payload []byte) []byte {
 h:=hmac.New(sha256.New,r.key)
 h.Write([]byte{direction});h.Write(payload)
 return append(append([]byte(nil),payload...),h.Sum(nil)[:macSize]...)
}
func (r *relay) verify(direction byte, packet []byte) bool {
 if len(packet)<header+macSize {return false}
 return hmac.Equal(packet,r.sign(direction,packet[:len(packet)-macSize]))
}
// Local proxy v2 encrypts arbitrary stream data and destination separately from v1.
func(r *relay) aead(direction byte)(cipher.AEAD,error){
 h:=hmac.New(sha256.New,r.key);h.Write([]byte("igla-relay-v2"));h.Write([]byte{direction})
 b,e:=aes.NewCipher(h.Sum(nil));if e!=nil{return nil,e};return cipher.NewGCM(b)
}
func(r *relay) decode(req []byte)([]byte,bool){
 if len(req)<header+macSize{return nil,false}
 if req[0]==1 {if r.proxy||!r.verify('Q',req){return nil,false};return req[header:len(req)-macSize],true}
 if req[0]!=2||!r.proxy||len(req)<header+nonceSize+macSize{return nil,false}
 g,e:=r.aead('Q');if e!=nil{return nil,false}
 data,e:=g.Open(nil,req[header:header+nonceSize],req[header+nonceSize:],req[:header]);return data,e==nil
}
func (r *relay) reply(req []byte,status byte,payload []byte) []byte {
 frame:=append([]byte(nil),req[:header]...);frame[1]=status
 if req[0]==1{return r.sign('R',append(frame,payload...))}
 g,e:=r.aead('R');if e!=nil{return nil};nonce:=make([]byte,nonceSize)
 if _,e=rand.Read(nonce);e!=nil{return nil}
 encrypted:=g.Seal(nil,nonce,payload,frame)
 return append(append(frame,nonce...),encrypted...)
}
func public(ip netip.Addr) bool {
 ip=ip.Unmap()
 if !ip.IsGlobalUnicast()||ip.IsPrivate()||ip.IsLoopback()||ip.IsLinkLocalUnicast(){return false}
 if ip.Is4(){b:=ip.As4();if b[0]==0||b[0]>=224{return false}}else if !netip.MustParsePrefix("2000::/3").Contains(ip){return false}
 for _,s:=range []string{"100.64.0.0/10","192.0.0.0/24","192.0.2.0/24","192.88.99.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","2001:db8::/32","2001:0::/32","2002::/16","64:ff9b::/96"} {
  if netip.MustParsePrefix(s).Contains(ip){return false}
 }
 return true
}
func dialTarget(target string)(net.Conn,error){return dialNetwork(target,"tcp")}
func dialNetwork(target,network string)(net.Conn,error){
 host,port,err:=net.SplitHostPort(target);if err!=nil{return nil,err}
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second);defer cancel()
 addresses,err:=net.DefaultResolver.LookupIPAddr(ctx,host);if err!=nil||len(addresses)==0{return nil,errors.New("target DNS")}
 for _,ip:=range addresses{a,ok:=netip.AddrFromSlice(ip.IP);if !ok||!public(a)||ip.Zone!=""{return nil,errors.New("unsafe target")}}
 d:=net.Dialer{}
 for _,ip:=range addresses{c,e:=d.DialContext(ctx,network,net.JoinHostPort(ip.IP.String(),port));if e==nil{return c,nil}}
 return nil,errors.New("target unavailable")
}
func(s *session) close(){if s.window!=nil{s.window.stop()};if s.conn!=nil{s.conn.Close();s.conn=nil};s.closed=true}
func (r *relay) expire(){
 r.mu.Lock();defer r.mu.Unlock()
 now:=time.Now()
 for id,s:=range r.sessions{
  // Never hold the session-map lock while waiting for a slow socket.
  if !s.mu.TryLock(){continue}
  if now.After(s.expires){s.close();delete(r.sessions,id)}else if !s.closed&&now.After(s.expires.Add(-ttl+idle)){s.close()}
  s.mu.Unlock()
 }
}
func(r *relay) exchange(req []byte,limit int) []byte {
 return r.exchangeTimed(req,limit,false)
}
func(r *relay) exchangeTimed(req []byte,limit int,fastTurn bool) []byte {
 if len(req)>header+maxData+macSize+nonceSize{return nil}
 data,valid:=r.decode(req);if !valid{return nil}
 v:=req[0];op:=req[1];id:=string(req[0:1])+string(req[2:18]);seq:=binary.BigEndian.Uint32(req[18:22])
 if fastTurn&&(op==13||op==14){return r.turnWindowExchange(req,data,id,seq,op)}
 dnsCarrier:=limit==dnsData
 if op>=6&&(v!=2||len(r.udpPorts)==0||(dnsCarrier&&!r.udpDNS)){return nil}
 if (dnsCarrier&&(op==7||op==8))||(!dnsCarrier&&op>=10){return nil}
 if v==2&&dnsCarrier{limit-=nonceSize}
 if op<1||op>12||(v==1&&op>3)||len(data)>limit||((op!=2&&op!=4&&op!=7&&op!=10)&&len(data)!=0){return nil}
 r.mu.Lock()
 s:=r.sessions[id]
 if s==nil{
  stamp:=int64(binary.BigEndian.Uint64(req[2:10]))
  now:=time.Now().Unix()
  if op!=1||seq!=0||stamp<now-90||stamp>now+30||len(r.sessions)>=maxSessions{r.mu.Unlock();return r.reply(req,2,nil)}
  s=&session{expires:time.Now().Add(ttl)}
  s.mu.Lock();r.sessions[id]=s;r.mu.Unlock()
  defer s.mu.Unlock()
  status:=byte(0)
  if v==1{c,err:=dialTarget(r.target);if err!=nil{s.close();status=2}else{s.conn=c}}
  var capability []byte
  if fastTurn&&status==0&&v==1{s.turnCapable=true;capability=[]byte("TW16")}
  s.lastReq=append([]byte(nil),req...);s.lastResp=r.reply(req,status,capability)
  return s.lastResp
 }
 r.mu.Unlock();s.mu.Lock()
 defer s.mu.Unlock()
 if seq==s.seq&&bytes.Equal(req,s.lastReq){return s.lastResp}
 if s.closed||op==1||seq!=s.seq+1||seq==0||(s.window!=nil&&op!=3){return r.reply(req,2,nil)}
 var payload []byte
 status:=byte(0)
 if op==3{s.close();status=1}else if v==2&&op==4{
  if s.conn!=nil||len(data)==0||len(s.destination)+len(data)>300{s.close();status=2}else{s.destination=append(s.destination,data...)}
 }else if v==2&&op==9{
  if s.conn!=nil||len(s.destination)!=0{s.close();status=2}
 }else if v==2&&(op==5||op==6){
  if s.conn!=nil||len(s.destination)==0{s.close();status=2}else{
   target:=string(s.destination);host,port,err:=net.SplitHostPort(target)
   ports,network:=r.ports,"tcp";if op==6{ports,network=r.udpPorts,"udp"}
   if err!=nil||host==""||!ports[port]{
    if fastTurn{log.Printf("TURN destination rejected: invalid endpoint or disallowed %s port %q",network,port)}
    s.close();status=2
   }else{
    c,e:=dialNetwork(target,network);if e!=nil{
     if fastTurn{log.Printf("TURN %s connect failed: %v",network,e)}
     s.close();status=2
    }else{s.conn=c;s.udp=op==6;s.udpOverDNS=dnsCarrier}
   }
   s.destination=nil
   if fastTurn&&op==5&&status==0{s.turnCapable=true;payload=[]byte("TW16")}
  }
 }else if op>=10&&op<=12&&s.udp&&s.conn!=nil&&s.udpOverDNS&&dnsCarrier{
  switch op{
  case 10:
   if len(data)==0||len(s.udpUpload)+len(data)>dnsUDPMax{s.close();status=2}else{s.udpUpload=append(s.udpUpload,data...)}
  case 11:
   s.conn.SetWriteDeadline(time.Now().Add(4*time.Second))
   n,e:=s.conn.Write(s.udpUpload)
   if e!=nil||n!=len(s.udpUpload){s.close();status=2}
   s.udpUpload=nil
  case 12:
   if len(s.udpDownload)==0{
    s.conn.SetReadDeadline(time.Now().Add(25*time.Millisecond))
    b:=make([]byte,dnsUDPMax+1);n,e:=s.conn.Read(b)
    if e==nil{if n<=dnsUDPMax{s.udpDownload=b[:n];status=3}}else if ne,ok:=e.(net.Error);!ok||!ne.Timeout(){s.close();status=2}
   }
   if len(s.udpDownload)>0{
    n:=len(s.udpDownload);status=3
    if n>limit{n=limit;status=4}
    payload=append([]byte(nil),s.udpDownload[:n]...)
    s.udpDownload=s.udpDownload[n:]
   }
  }
 }else if (op==7||op==8)&&s.udp&&s.conn!=nil&&!s.udpOverDNS{
  if op==7{
   s.conn.SetWriteDeadline(time.Now().Add(4*time.Second))
   n,e:=s.conn.Write(data);if e!=nil||n!=len(data){s.close();status=2}
  }
  if status==0{
   s.conn.SetReadDeadline(time.Now().Add(25*time.Millisecond))
   // One read per datagram; discard oversize rather than truncate.
   b:=make([]byte,65536);n,e:=s.conn.Read(b)
   if e==nil{if n<=limit{status=3;payload=b[:n]}}else if ne,ok:=e.(net.Error);!ok||!ne.Timeout(){s.close();status=2}
  }
 }else if op!=2||s.conn==nil||s.udp{s.close();status=2}else{
  if len(data)>0{
   s.conn.SetWriteDeadline(time.Now().Add(4*time.Second))
   n,err:=s.conn.Write(data)
   if err!=nil||n!=len(data){s.close();status=2}
  }
  if status==0{
   wait:=50*time.Millisecond
   // TURN uses small datagrams. Do not block each upload for a reply;
   // a following poll can collect any pending downstream data.
   if fastTurn{if len(data)>0{wait=3*time.Millisecond}else{wait=15*time.Millisecond}}
   s.conn.SetReadDeadline(time.Now().Add(wait))
   b:=make([]byte,limit)
   n,err:=s.conn.Read(b);payload=b[:n]
   if err!=nil{
    if ne,ok:=err.(net.Error);ok&&ne.Timeout(){}else if errors.Is(err,io.EOF){s.close();status=1}else{s.close();status=2}
   }
  }
 }
 s.seq=seq;s.expires=time.Now().Add(ttl)
 s.lastReq=append([]byte(nil),req...);s.lastResp=r.reply(req,status,payload)
 return s.lastResp
}

 // TURN TCP window: independently numbered upload and download requests.
 // The legacy control sequence remains available for authenticated close.
const turnWindowSize uint32=16
const turnSeqMask uint32=0x3fffffff
type turnChunk struct{data []byte; status byte}
type turnWindow struct{
 conn net.Conn
 done chan struct{}
 once sync.Once
 upMu,downMu sync.Mutex
 upNext,downNext,downAck uint32
 up map[uint32][]byte
 down map[uint32]turnChunk
 upEOF,upFailed bool
 downEOF bool
 wake chan struct{}
}
func newTurnWindow(c net.Conn)*turnWindow{
 w:=&turnWindow{conn:c,done:make(chan struct{}),upNext:1,downNext:1,up:make(map[uint32][]byte),down:make(map[uint32]turnChunk),wake:make(chan struct{},1)}
 go w.readLoop()
 return w
}
func(w *turnWindow) stop(){w.once.Do(func(){close(w.done)})}
func(w *turnWindow) readLoop(){
 for{
  w.downMu.Lock()
  full:=len(w.down)>=int(turnWindowSize)
  w.downMu.Unlock()
  if full{select{case <-w.done:return;case <-w.wake:continue}}
  select{case <-w.done:return;default:}
  b:=make([]byte,1024)
  n,e:=w.conn.Read(b)
  status:=byte(0)
  if e!=nil{if errors.Is(e,io.EOF){status=1}else{status=2}}
  if n==0&&e==nil{continue}
  w.downMu.Lock()
  w.down[w.downNext]=turnChunk{b[:n],status};w.downNext++
  if e!=nil{w.downEOF=true}
  w.downMu.Unlock()
  if e!=nil{return}
 }
}
func(w *turnWindow) upload(index uint32,data []byte)byte{
 w.upMu.Lock();defer w.upMu.Unlock()
 if w.upFailed{return 2}
 if index<w.upNext{return 0}
 if w.upEOF{return 2}
 if index-w.upNext>=turnWindowSize{return 4}
 if old,ok:=w.up[index];ok{if !bytes.Equal(old,data){return 2};return 0}
 w.up[index]=append([]byte(nil),data...)
 for {
  b,ok:=w.up[w.upNext];if !ok{break}
  delete(w.up,w.upNext)
  if len(b)==0{
   if c,ok:=w.conn.(*net.TCPConn);ok{if c.CloseWrite()!=nil{w.upFailed=true;return 2}}else{w.upFailed=true;return 2}
   w.upEOF=true;w.upNext++;break
  }
  w.conn.SetWriteDeadline(time.Now().Add(4*time.Second))
  n,e:=w.conn.Write(b)
  if e!=nil||n!=len(b){w.upFailed=true;return 2}
  w.upNext++
 }
 return 0
}
func(w *turnWindow) download(index,ack uint32)(byte,[]byte){
 w.downMu.Lock();defer w.downMu.Unlock()
 if ack>=index||ack>=w.downNext{return 2,nil}
 if ack>w.downAck{
  for i:=w.downAck+1;i<=ack;i++{delete(w.down,i)}
  w.downAck=ack
  select{case w.wake<-struct{}{}:default:}
 }
 if index<=w.downAck||index-w.downAck>turnWindowSize{return 2,nil}
 if b,ok:=w.down[index];ok{return b.status,b.data}
 if w.downEOF{return 1,nil}
 return 4,nil
}
func(r *relay) turnWindowExchange(req,data []byte,id string,seq uint32,op byte)[]byte{
 index:=seq&turnSeqMask
 if index==0||(op==13&&(seq>>30!=1||len(data)>1024))||(op==14&&(seq>>30!=2||len(data)!=4)){return nil}
 r.mu.Lock();s:=r.sessions[id];r.mu.Unlock()
 if s==nil{return r.reply(req,2,nil)}
 s.mu.Lock()
 if s.closed||s.conn==nil||s.udp||!s.turnCapable{s.mu.Unlock();return r.reply(req,2,nil)}
 if s.window==nil{s.window=newTurnWindow(s.conn)}
 w:=s.window;s.expires=time.Now().Add(ttl);s.mu.Unlock()
 if op==13{return r.reply(req,w.upload(index,data),nil)}
 status,payload:=w.download(index,binary.BigEndian.Uint32(data))
 return r.reply(req,status,payload)
}

func(r *relay) http(w http.ResponseWriter,q *http.Request){
 if q.Method!="POST"||q.URL.Path!="/v1/relay"{http.NotFound(w,q);return}
 b,err:=io.ReadAll(http.MaxBytesReader(w,q.Body,header+maxData+macSize+nonceSize))
 if err!=nil{http.Error(w,"bad request",400);return}
 reply:=r.exchange(b,maxData)
 if reply==nil{http.Error(w,"denied",403);return}
 w.Header().Set("Content-Type","application/octet-stream");w.Header().Set("Cache-Control","no-store")
 w.Write(reply)
}
// A minimal authoritative TXT endpoint; the query's authenticated frame is
// base32 split into labels. No recursion, no arbitrary DNS forwarding.
func wireName(name string) []byte {
 var out []byte
 for _,l:=range strings.Split(name,"."){out=append(out,byte(len(l)));out=append(out,[]byte(l)...)}
 return append(out,0)
}
func dnsRecord(name []byte,typ uint16,data []byte) []byte {
 b:=append([]byte(nil),name...)
 b=binary.BigEndian.AppendUint16(b,typ);b=binary.BigEndian.AppendUint16(b,1)
 b=binary.BigEndian.AppendUint32(b,0);b=binary.BigEndian.AppendUint16(b,uint16(len(data)))
 return append(b,data...)
}
func(r *relay) dns(q []byte,zone,ns string) []byte{
 if len(q)<17||len(q)>512||binary.BigEndian.Uint16(q[4:6])!=1||q[2]&0xf8!=0{return nil}
 i:=12;labels:=[]string{}
 for{
  if i>=len(q){return nil};n:=int(q[i]);i++
  if n==0{break};if n>63||i+n>len(q){return nil}
  labels=append(labels,strings.ToLower(string(q[i:i+n])));i+=n
 }
 if i+4>len(q)||binary.BigEndian.Uint16(q[i+2:i+4])!=1{return nil}
 typ:=binary.BigEndian.Uint16(q[i:i+2]);end:=i+4
 suffix:=strings.Split(zone,".")
 if len(labels)<len(suffix)||strings.Join(labels[len(labels)-len(suffix):],".")!=zone{return nil}
 out:=append([]byte(nil),q[:end]...)
 out[2]=0x84|(q[2]&1);out[3]=0
 binary.BigEndian.PutUint16(out[6:8],0)
 binary.BigEndian.PutUint16(out[8:10],0);binary.BigEndian.PutUint16(out[10:12],0)
 var record []byte
 if len(labels)==len(suffix)&&typ==2{
  record=dnsRecord([]byte{0xc0,0x0c},2,wireName(ns))
 }else if len(labels)==len(suffix)&&typ==6{
  soa:=append(wireName(ns),wireName("hostmaster."+zone)...)
  for _,v:=range []uint32{1,60,60,300,0}{soa=binary.BigEndian.AppendUint32(soa,v)}
  record=dnsRecord([]byte{0xc0,0x0c},6,soa)
 }else if typ==16&&len(labels)>len(suffix){
  enc:=strings.ToUpper(strings.Join(labels[:len(labels)-len(suffix)],""))
  raw,err:=base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enc)
  if err==nil&&len(raw)<=header+48+macSize{
   reply:=r.exchange(raw,dnsData)
   if reply!=nil{
    txt:=base64.RawURLEncoding.EncodeToString(reply)
    if len(txt)<=255{record=dnsRecord([]byte{0xc0,0x0c},16,append([]byte{byte(len(txt))},[]byte(txt)...))}
   }
  }
 }
 if len(record)==0{return out} // authoritative NODATA for minimized NS queries
 if len(out)+len(record)>512{return nil}
 binary.BigEndian.PutUint16(out[6:8],1)
 return append(out,record...)
}
func(r *relay) serveDNS(addr,zone,ns string)error{
 c,err:=net.ListenPacket("udp",addr);if err!=nil{return err};defer c.Close()
 slots:=make(chan struct{},32)
 for{
  buf:=make([]byte,513);n,peer,err:=c.ReadFrom(buf);if err!=nil{return err}
  select{case slots<-struct{}{}:
   go func(q []byte,a net.Addr){defer func(){<-slots}();if reply:=r.dns(q,zone,ns);reply!=nil{c.WriteTo(reply,a)}}(buf[:n],peer)
  default:}
 }
}
// ICMP has its own directional AEAD envelope, including fixed-target v1.
// Ignore ordinary echo traffic and authenticate before invoking the relay.
func(r *relay) icmpCipher(direction byte)(cipher.AEAD,error){return r.carrierCipher("igla-icmp-v1",direction)}
func(r *relay) carrierCipher(label string,direction byte)(cipher.AEAD,error){
 h:=hmac.New(sha256.New,r.key);h.Write([]byte(label));h.Write([]byte{direction})
 b,e:=aes.NewCipher(h.Sum(nil));if e!=nil{return nil,e};return cipher.NewGCM(b)
}
func checksumICMP(b []byte)uint16{
 var sum uint32
 for len(b)>=2{sum+=uint32(binary.BigEndian.Uint16(b));b=b[2:]}
 if len(b)==1{sum+=uint32(b[0])<<8}
 for sum>>16!=0{sum=(sum&65535)+(sum>>16)}
 return ^uint16(sum)
}
func(r *relay) icmp(q []byte)[]byte{
 if len(q)<8+32+header+macSize||len(q)>1440||q[0]!=8||q[1]!=0||!bytes.Equal(q[8:12],[]byte("IQ01"))||checksumICMP(q)!=0{return nil}
 g,e:=r.icmpCipher('Q');if e!=nil{return nil}
 raw,e:=g.Open(nil,q[12:24],q[24:],q[8:12]);if e!=nil{return nil}
 reply:=r.exchange(raw,icmpData);if reply==nil{return nil}
 g,e=r.icmpCipher('R');if e!=nil{return nil}
 nonce:=make([]byte,nonceSize);if _,e=rand.Read(nonce);e!=nil{return nil}
 out:=make([]byte,8);copy(out[4:8],q[4:8])
 magic:=[]byte("IR01");out=append(out,magic...);out=append(out,nonce...);out=append(out,g.Seal(nil,nonce,reply,magic)...)
 if len(out)>1440{return nil}
 binary.BigEndian.PutUint16(out[2:4],checksumICMP(out));return out
}
func(r *relay) serveICMP(address string)error{
 c,e:=net.ListenPacket("ip4:icmp",address);if e!=nil{return e};defer c.Close()
 slots:=make(chan struct{},32)
 for{
  buf:=make([]byte,2048);n,peer,e:=c.ReadFrom(buf);if e!=nil{return e}
  ip,ok:=peer.(*net.IPAddr);if !ok{continue}
  a,ok:=netip.AddrFromSlice(ip.IP);if !ok||!public(a){continue}
  select{case slots<-struct{}{}:
   go func(q []byte,p net.Addr){defer func(){<-slots}();if reply:=r.icmp(q);reply!=nil{c.WriteTo(reply,p)}}(buf[:n],peer)
  default:}
 }
}
// Datagram endpoint for a colocated authenticated MASQUE CONNECT-UDP proxy.
// Never bind this carrier publicly.
func(r *relay) serveMasqueUDP(address string)error{
 a,e:=net.ResolveUDPAddr("udp4",address);if e!=nil||!a.IP.IsLoopback()||a.Port==0{return errors.New("MASQUE relay UDP must bind explicit loopback")}
 c,e:=net.ListenUDP("udp4",a);if e!=nil{return e};defer c.Close()
 slots:=make(chan struct{},32)
 for{
  b:=make([]byte,1075);n,p,e:=c.ReadFromUDP(b);if e!=nil{return e}
  if n>1074||!p.IP.IsLoopback(){continue}
  select{case slots<-struct{}{}:
   go func(q []byte,peer *net.UDPAddr){defer func(){<-slots}();if reply:=r.exchange(q,1024);reply!=nil{c.WriteToUDP(reply,peer)}}(b[:n],p)
  default:}
 }
}
// TURN peer accepts only authenticated encrypted frames.
func(r *relay) turnFrame(q []byte)[]byte{
 if len(q)<70||len(q)>1106||!bytes.Equal(q[:4],[]byte("TQ01")){return nil}
 g,e:=r.carrierCipher("igla-turn-v1",'Q');if e!=nil{return nil}
 raw,e:=g.Open(nil,q[4:16],q[16:],q[:4]);if e!=nil{return nil}
 reply:=r.exchangeTimed(raw,1024,true);if reply==nil{return nil}
 g,e=r.carrierCipher("igla-turn-v1",'R');if e!=nil{return nil}
 nonce:=make([]byte,nonceSize);if _,e=rand.Read(nonce);e!=nil{return nil}
 magic:=[]byte("TR01");out:=append(append([]byte(nil),magic...),nonce...)
 return g.Seal(out,nonce,reply,magic)
}
func(r *relay) serveTurnUDP(address string)error{
 a,e:=net.ResolveUDPAddr("udp4",address);if e!=nil||a.Port==0{return errors.New("TURN peer requires IPv4 UDP bind")}
 c,e:=net.ListenUDP("udp4",a);if e!=nil{return e};defer c.Close()
 slots:=make(chan struct{},32)
 for{
  b:=make([]byte,1107);n,p,e:=c.ReadFromUDP(b);if e!=nil{return e}
  if n>1106{continue}
  select{case slots<-struct{}{}:
   go func(q []byte,peer *net.UDPAddr){defer func(){<-slots}();if reply:=r.turnFrame(q);reply!=nil{c.WriteToUDP(reply,peer)}}(b[:n],p)
  default:}
 }
}

const cloudMax=8274
type cloudStore struct{
 host,bucket,prefix,region,access,secret string
 client *http.Client
}
func cloudMatch(pattern,value string)bool{return regexp.MustCompile(pattern).MatchString(value)}
func newCloudStore(provider,host,bucket,prefix,region string)(*cloudStore,error){
 allowed:=provider=="yandex"&&host=="storage.yandexcloud.net"&&region=="ru-central1"||
  provider=="vk"&&cloudMatch("^hb(\\.[a-z0-9-]+)?\\.vkcloud-storage\\.ru$",host)||
  provider=="selectel"&&cloudMatch("^s3\\.[a-z0-9-]+\\.storage\\.selcloud\\.ru$",host)
 access,secret:=os.Getenv("IGLA_S3_ACCESS_KEY"),os.Getenv("IGLA_S3_SECRET_KEY")
 if !allowed||!cloudMatch("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$",bucket)||
  !cloudMatch("^[A-Za-z0-9_-]{1,64}$",prefix)||!cloudMatch("^[a-z0-9-]{1,32}$",region)||
  !cloudMatch("^[A-Za-z0-9_-]{1,128}$",access)||!cloudMatch("^[!-~]{1,256}$",secret){return nil,errors.New("invalid cloud mailbox configuration")}
 tr:=&http.Transport{DialContext:(&net.Dialer{Timeout:5*time.Second}).DialContext,TLSHandshakeTimeout:5*time.Second,MaxIdleConns:16,MaxIdleConnsPerHost:16,IdleConnTimeout:30*time.Second}
 return &cloudStore{host:host,bucket:bucket,prefix:prefix,region:region,access:access,secret:secret,client:&http.Client{Transport:tr,Timeout:12*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}},nil
}
func cloudHash(data []byte)string{h:=sha256.Sum256(data);return hex.EncodeToString(h[:])}
func cloudHmac(key []byte,value string)[]byte{m:=hmac.New(sha256.New,key);m.Write([]byte(value));return m.Sum(nil)}
func(s *cloudStore) request(method,key string,query url.Values,data []byte,limit int)(int,[]byte,error){
 path:="/"+s.bucket
 if key!=""{path+="/"+key}
 qs:=query.Encode()
 endpoint:="https://"+s.host+path
 if qs!=""{endpoint+="?"+qs}
 date:=time.Now().UTC().Format("20060102T150405Z");day:=date[:8]
 scope:=day+"/"+s.region+"/s3/aws4_request"
 hash:=cloudHash(data);signed:="host;x-amz-content-sha256;x-amz-date"
 canonical:=method+"\n"+path+"\n"+qs+"\nhost:"+s.host+"\nx-amz-content-sha256:"+hash+"\nx-amz-date:"+date+"\n\n"+signed+"\n"+hash
 toSign:="AWS4-HMAC-SHA256\n"+date+"\n"+scope+"\n"+cloudHash([]byte(canonical))
 k:=cloudHmac(cloudHmac(cloudHmac(cloudHmac([]byte("AWS4"+s.secret),day),s.region),"s3"),"aws4_request")
 signature:=hex.EncodeToString(cloudHmac(k,toSign))
 req,e:=http.NewRequest(method,endpoint,bytes.NewReader(data));if e!=nil{return 0,nil,e}
 req.Header.Set("x-amz-date",date);req.Header.Set("x-amz-content-sha256",hash)
 req.Header.Set("Authorization","AWS4-HMAC-SHA256 Credential="+s.access+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
 req.Header.Set("Cache-Control","no-store")
 resp,e:=s.client.Do(req);if e!=nil{return 0,nil,errors.New("S3 request failed")};defer resp.Body.Close()
 b,e:=io.ReadAll(io.LimitReader(resp.Body,int64(limit+1)));if e!=nil||len(b)>limit{return resp.StatusCode,nil,errors.New("S3 response too large")}
 return resp.StatusCode,b,nil
}
func(r *relay) cloudFrame(id string,q []byte)[]byte{
 if len(q)<70||len(q)>cloudMax||!bytes.Equal(q[:4],[]byte("CQ01")){return nil}
 g,e:=r.carrierCipher("igla-cloud-v1",'Q');if e!=nil{return nil}
 aad:=append([]byte("CQ01"),[]byte(id)...)
 raw,e:=g.Open(nil,q[4:16],q[16:],aad);if e!=nil{return nil}
 reply:=r.exchange(raw,maxData);if reply==nil{return nil}
 g,e=r.carrierCipher("igla-cloud-v1",'R');if e!=nil{return nil}
 nonce:=make([]byte,nonceSize);if _,e=rand.Read(nonce);e!=nil{return nil}
 magic:=[]byte("CR01");out:=append(append([]byte(nil),magic...),nonce...)
 return g.Seal(out,nonce,reply,append([]byte("CR01"),[]byte(id)...))
}
func(r *relay) serveCloud(s *cloudStore)error{
 type listResult struct{Contents []struct{Key string; LastModified time.Time} `xml:"Contents"`}
 prefix:=s.prefix+"/q/"
 for{
  code,data,e:=s.request("GET","",url.Values{"list-type":{"2"},"max-keys":{"64"},"prefix":{prefix}},nil,131072)
  if e!=nil||code!=200{time.Sleep(2*time.Second);continue}
  var list listResult
  if xml.Unmarshal(data,&list)!=nil{time.Sleep(2*time.Second);continue}
  var wg sync.WaitGroup
  count:=0
  for _,item:=range list.Contents{
   if count>=16{break}
   if !strings.HasPrefix(item.Key,prefix){continue}
   id:=strings.TrimPrefix(item.Key,prefix)
   if !cloudMatch("^[0-9a-f]{32}$",id){continue}
   count++;wg.Add(1)
   go func(id,key string,modified time.Time){
    defer wg.Done()
    if modified.IsZero()||time.Since(modified)>2*time.Minute{s.request("DELETE",key,nil,nil,4096);return}
    code,q,e:=s.request("GET",key,nil,nil,cloudMax)
    if e!=nil||code!=200{return}
    reply:=r.cloudFrame(id,q)
    if reply!=nil{
     code,_,e=s.request("PUT",s.prefix+"/r/"+id,nil,reply,4096)
     if e!=nil||(code!=200&&code!=201&&code!=204){return}
    }
    s.request("DELETE",key,nil,nil,4096)
   }(id,item.Key,item.LastModified)
  }
  wg.Wait()
  time.Sleep(500*time.Millisecond)
 }
}
func main(){
 target:=flag.String("target","","fixed public TLS upstream host:port")
 proxy:=flag.Bool("local-proxy",false,"authenticated encrypted public TCP relay, exclusive with -target")
 ports:=flag.String("ports","80,443","permitted public TCP ports in local-proxy mode")
 udpPorts:=flag.String("udp-ports","","permitted public UDP ports in local-proxy mode; empty disables")
 udpDNS:=flag.Bool("udp-dns",false,"explicitly enable experimental fragmented UDP over authoritative DNS")
 httpAddr:=flag.String("http","127.0.0.1:8080","HTTP listener behind HTTPS reverse proxy; empty disables")
 dnsAddr:=flag.String("dns","","authoritative UDP DNS listener; empty disables")
 icmpAddr:=flag.String("icmp","","IPv4 ICMP listener address; empty disables; requires CAP_NET_RAW")
 cloudProvider:=flag.String("cloud-provider","","private S3 mailbox: yandex, vk, selectel")
 cloudHost:=flag.String("cloud-host","","provider S3 API host")
 cloudBucket:=flag.String("cloud-bucket","","private bucket")
 cloudPrefix:=flag.String("cloud-prefix","","dedicated mailbox prefix")
 cloudRegion:=flag.String("cloud-region","","S3 signing region")
 turnAddr:=flag.String("turn-udp","","authenticated TURN peer UDP listener; empty disables")
 masqueAddr:=flag.String("masque-udp","","loopback UDP relay behind authenticated CONNECT-UDP proxy")
 zone:=flag.String("zone","","delegated DNS zone (without trailing dot, max 64 chars)")
 ns:=flag.String("ns","","authoritative nameserver hostname outside delegated zone")
 flag.Parse()
 key,err:=hex.DecodeString(os.Getenv("IGLA_RELAY_KEY"))
 if err!=nil||len(key)!=32||(*target!="")==*proxy||(*httpAddr==""&&*dnsAddr==""&&*icmpAddr==""&&*masqueAddr==""&&*turnAddr==""&&*cloudProvider==""){log.Fatal("set IGLA_RELAY_KEY; choose exactly one of -target or -local-proxy")}
 if !*proxy{if _,p,e:=net.SplitHostPort(*target);e!=nil||p==""{log.Fatal("invalid target")}}
 allowed:=map[string]bool{}
 for _,p:=range strings.Split(*ports,","){n,e:=strconv.Atoi(p);if e!=nil||n<1||n>65535||strconv.Itoa(n)!=p{log.Fatal("invalid allowed port")};allowed[p]=true}
 udpAllowed:=map[string]bool{}
 if *udpDNS&&(!*proxy||*dnsAddr==""||*udpPorts==""){log.Fatal("UDP DNS requires local-proxy, DNS listener and UDP ports")}
 if *udpPorts!=""{if !*proxy||(*httpAddr==""&&!*udpDNS&&*icmpAddr==""&&*masqueAddr==""&&*turnAddr==""&&*cloudProvider==""){log.Fatal("UDP requires enabled local-proxy carrier")};for _,p:=range strings.Split(*udpPorts,","){n,e:=strconv.Atoi(p);if e!=nil||n<1||n>65535||strconv.Itoa(n)!=p{log.Fatal("invalid UDP port")};udpAllowed[p]=true}}
 *zone=strings.TrimSuffix(strings.ToLower(*zone),".")
 *ns=strings.TrimSuffix(strings.ToLower(*ns),".")
 if *dnsAddr!=""&&(!strings.Contains(*ns,".")||len(*ns)>100||strings.HasSuffix(*ns,"."+*zone)||*ns==*zone){log.Fatal("configure external authoritative -ns hostname")}
 if *dnsAddr!=""{if len(*zone)>64||!strings.Contains(*zone,"."){log.Fatal("invalid DNS zone")};for _,l:=range strings.Split(*zone,"."){if len(l)==0||len(l)>63||strings.ContainsAny(l," /:"){log.Fatal("invalid DNS zone")}}}
 r:=&relay{key:key,target:*target,proxy:*proxy,ports:allowed,udpPorts:udpAllowed,udpDNS:*udpDNS,sessions:make(map[string]*session)}
 go func(){for range time.Tick(5*time.Second){r.expire()}}()
 errs:=make(chan error,6)
 if *httpAddr!=""{srv:=&http.Server{Addr:*httpAddr,Handler:http.HandlerFunc(r.http),ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:12*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:8192};go func(){errs<-srv.ListenAndServe()}()}
 if *dnsAddr!=""{go func(){errs<-r.serveDNS(*dnsAddr,*zone,*ns)}()}
 if *icmpAddr!=""{go func(){errs<-r.serveICMP(*icmpAddr)}()}
 if *masqueAddr!=""{go func(){errs<-r.serveMasqueUDP(*masqueAddr)}()}
 if *turnAddr!=""{go func(){errs<-r.serveTurnUDP(*turnAddr)}()}
 if *cloudProvider!=""{s,e:=newCloudStore(*cloudProvider,*cloudHost,*cloudBucket,*cloudPrefix,*cloudRegion);if e!=nil{log.Fatal(e)};go func(){errs<-r.serveCloud(s)}()}
 log.Fatal(fmt.Errorf("listener stopped: %w",<-errs))
}
