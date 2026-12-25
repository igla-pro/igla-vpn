package main

import (
 "crypto/subtle"
 "crypto/tls"
 "encoding/json"
 "flag"
 "io"
 "log"
 "net"
 "net/http"
 "net/netip"
 "os"
 "sync"
 "time"

 "github.com/pion/ice/v4"
 "github.com/pion/webrtc/v4"
)

// Operator-controlled WebRTC DataChannel bridge to the loopback igLA relay.
// TLS authenticates signaling; ICE/DTLS/SCTP carry authenticated relay frames.
func main(){
 listen:=flag.String("listen",":443","HTTPS signaling listener")
 iceBind:=flag.String("ice-bind","0.0.0.0:8446","UDP ICE listener")
 publicIP:=flag.String("public-ip","","public IPv4 advertised as ICE host")
 relayAddr:=flag.String("relay","127.0.0.1:8444","igLA loopback UDP relay")
 cert:=flag.String("cert","","TLS certificate PEM")
 key:=flag.String("tls-key","","TLS private key PEM")
 flag.Parse()
 token:=os.Getenv("IGLA_RELAY_KEY")
 if len(token)!=64||*cert==""||*key==""{log.Fatal("configure token and TLS certificate")}
 for _,ch:=range token{if !(ch>='0'&&ch<='9'||ch>='a'&&ch<='f'){log.Fatal("token must be lowercase hex")}}
 ip,e:=netip.ParseAddr(*publicIP);if e!=nil||!ip.Is4()||!ip.IsGlobalUnicast()||ip.IsPrivate()||ip.IsLoopback(){log.Fatal("public IPv4 required")}
 dst,e:=net.ResolveUDPAddr("udp4",*relayAddr);if e!=nil||!dst.IP.IsLoopback()||dst.Port==0{log.Fatal("relay must be loopback UDP")}
 socket,e:=net.ListenPacket("udp4",*iceBind);if e!=nil{log.Fatal(e)};defer socket.Close()
 mux:=ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn:socket});defer mux.Close()
 se:=webrtc.SettingEngine{}
 se.SetLite(true)
 se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
 se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
 se.SetNAT1To1IPs([]string{ip.String()},webrtc.ICECandidateTypeHost)
 se.SetICEUDPMux(mux)
 se.SetICETimeouts(10*time.Second,15*time.Second,3*time.Second)
 api:=webrtc.NewAPI(webrtc.WithSettingEngine(se))
 slots:=make(chan struct{},64)
 handler:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Method!=http.MethodPost||r.URL.Path!="/v1/webrtc"||r.URL.RawQuery!=""{http.NotFound(w,r);return}
  if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")),[]byte("Bearer "+token))!=1{http.Error(w,"unauthorized",401);return}
  select{case slots<-struct{}{}:default:http.Error(w,"busy",503);return}
  pc,e:=api.NewPeerConnection(webrtc.Configuration{});if e!=nil{<-slots;http.Error(w,"unavailable",503);return}
  done:=make(chan struct{});var once sync.Once
  finish:=func(){once.Do(func(){close(done);<-slots;go pc.Close()})}
  started:=false;defer func(){if !started{finish()}}()
  pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState){if state==webrtc.PeerConnectionStateClosed||state==webrtc.PeerConnectionStateFailed{finish()}})
  opened:=make(chan struct{});var channelOnce sync.Once
  pc.OnDataChannel(func(dc *webrtc.DataChannel){
   if dc.Label()!="igla-relay-v1"{dc.Close();return}
   used:=false;channelOnce.Do(func(){used=true;close(opened)})
   if !used{dc.Close();return}
   dc.OnClose(finish)
   q:=make(chan []byte,8)
   dc.OnMessage(func(m webrtc.DataChannelMessage){if m.IsString||len(m.Data)<38||len(m.Data)>1074{return};select{case q<-append([]byte(nil),m.Data...):default:}})
   go func(){
    defer finish()
    udp,e:=net.DialUDP("udp4",nil,dst);if e!=nil{return};defer udp.Close()
    for{
     select{
     case <-done:return
     case <-time.After(60*time.Second):return
     case data:=<-q:
      udp.SetDeadline(time.Now().Add(7*time.Second))
      if _,e=udp.Write(data);e!=nil{return}
      b:=make([]byte,1075);n,e:=udp.Read(b)
      if e!=nil{if ne,ok:=e.(net.Error);ok&&ne.Timeout(){continue};return}
      if n<38||n>1074{continue}
      if e=dc.Send(b[:n]);e!=nil{return}
     }
    }
   }()
  })
  body,e:=io.ReadAll(http.MaxBytesReader(w,r.Body,65536));if e!=nil{http.Error(w,"invalid offer",400);return}
  var offer webrtc.SessionDescription
  if json.Unmarshal(body,&offer)!=nil||offer.Type!=webrtc.SDPTypeOffer{http.Error(w,"invalid offer",400);return}
  if e=pc.SetRemoteDescription(offer);e!=nil{http.Error(w,"invalid offer",400);return}
  answer,e:=pc.CreateAnswer(nil);if e!=nil{http.Error(w,"answer failed",500);return}
  gathered:=webrtc.GatheringCompletePromise(pc)
  if e=pc.SetLocalDescription(answer);e!=nil{http.Error(w,"answer failed",500);return}
  select{case <-r.Context().Done():return;case <-done:return;case <-time.After(10*time.Second):http.Error(w,"timeout",504);return;case <-gathered:}
  w.Header().Set("Content-Type","application/json");w.Header().Set("Cache-Control","no-store")
  if e=json.NewEncoder(w).Encode(pc.LocalDescription());e!=nil{return}
  started=true
  go func(){select{case <-done:case <-opened:case <-time.After(30*time.Second):finish()}}()
 })
 srv:=&http.Server{Addr:*listen,Handler:handler,ReadHeaderTimeout:5*time.Second,ReadTimeout:15*time.Second,WriteTimeout:20*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:8192,TLSConfig:&tls.Config{MinVersion:tls.VersionTLS12}}
 log.Fatal(srv.ListenAndServeTLS(*cert,*key))
}
