package main

import (
 "context"
 "crypto/subtle"
 "errors"
 "flag"
 "log"
 "net"
 "net/http"
 "os"
 "strconv"
 "time"

 "github.com/sagernet/quic-go"
 "github.com/sagernet/quic-go/http3"
)

// A deliberately fixed-destination RFC 9298 CONNECT-UDP proxy for the
// colocated igLA datagram relay. It is not a general-purpose open proxy.
func main(){
 listen:=flag.String("listen",":443","QUIC listener")
 port:=flag.Int("relay-port",8444,"loopback UDP relay port")
 cert:=flag.String("cert","","TLS chain PEM")
 key:=flag.String("tls-key","","TLS private key PEM")
 flag.Parse()
 token:=os.Getenv("IGLA_RELAY_KEY")
 if len(token)!=64||*port<1||*port>65535||*cert==""||*key==""{log.Fatal("configure relay token, port and TLS certificate")}
 for _,c:=range token{if !(c>='0'&&c<='9'||c>='a'&&c<='f'){log.Fatal("token must be lowercase hex")}}
 expected:="/.well-known/masque/udp/127.0.0.1/"+strconv.Itoa(*port)+"/"
 slots:=make(chan struct{},64)
 handler:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Method!=http.MethodConnect||r.Proto!="connect-udp"||r.URL.Path!=expected||r.URL.RawQuery!=""{http.NotFound(w,r);return}
  if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")),[]byte("Bearer "+token))!=1{http.Error(w,"unauthorized",http.StatusUnauthorized);return}
  streamer,ok:=w.(http3.HTTPStreamer);if !ok{http.Error(w,"HTTP datagrams unavailable",http.StatusBadRequest);return}
  settings,ok:=w.(http3.Settingser);if !ok{http.Error(w,"HTTP settings unavailable",http.StatusBadRequest);return}
  select{case <-settings.ReceivedSettings():case <-r.Context().Done():return;case <-time.After(5*time.Second):http.Error(w,"HTTP settings timeout",http.StatusBadRequest);return}
  if settings.Settings()==nil||!settings.Settings().EnableDatagrams{http.Error(w,"HTTP datagrams required",http.StatusBadRequest);return}
  select{case slots<-struct{}{}:defer func(){<-slots}();default:http.Error(w,"busy",http.StatusServiceUnavailable);return}
  c,e:=net.DialUDP("udp4",nil,&net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:*port});if e!=nil{http.Error(w,"relay unavailable",http.StatusServiceUnavailable);return};defer c.Close()
  w.Header().Set("Capsule-Protocol","?1");w.WriteHeader(http.StatusOK)
  stream:=streamer.HTTPStream()
  defer stream.Close()
  defer stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
  for{
   ctx,cancel:=context.WithTimeout(r.Context(),30*time.Second)
   data,e:=stream.ReceiveDatagram(ctx);cancel()
   if e!=nil{return}
   if len(data)<39||len(data)>1075||data[0]!=0{continue}
   c.SetDeadline(time.Now().Add(7*time.Second))
   if _,e=c.Write(data[1:]);e!=nil{return}
   b:=make([]byte,1075);n,e:=c.Read(b)
   if e!=nil{var ne net.Error;if errors.As(e,&ne)&&ne.Timeout(){continue};return}
   if n>1074{continue}
   if e=stream.SendDatagram(append([]byte{0},b[:n]...));e!=nil{return}
  }
 })
 srv:=&http3.Server{Addr:*listen,Handler:handler,EnableDatagrams:true,MaxHeaderBytes:8192,QUICConfig:&quic.Config{EnableDatagrams:true,MaxIdleTimeout:40*time.Second}}
 log.Fatal(srv.ListenAndServeTLS(*cert,*key))
}
