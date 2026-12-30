package main

import (
 "crypto/rand"
 "crypto/subtle"
 "encoding/base64"
 "encoding/binary"
 "encoding/json"
 "fmt"
 "io"
 "net"
 "os"
 "strings"
 "time"

 "golang.org/x/crypto/ssh"
)

type config struct {
 Address string
 User string
 Password string
 Fingerprint string
 Token string
}

func run() error {
 var cfg config
 if err := json.NewDecoder(io.LimitReader(os.Stdin, 32768)).Decode(&cfg); err != nil { return fmt.Errorf("CONFIG") }
 token, err := base64.StdEncoding.DecodeString(cfg.Token)
 if err != nil || len(token) != 32 || cfg.User == "" || cfg.Password == "" || !strings.HasPrefix(cfg.Fingerprint,"SHA256:") { return fmt.Errorf("CONFIG") }
 host, _, err := net.SplitHostPort(cfg.Address)
 if err != nil || host != "127.0.0.1" {return fmt.Errorf("LOCAL_ENDPOINT")}
 // The stored pin is a fingerprint, not an algorithm. Try the usual ED25519
 // key first; if a different key is offered, reconnect using remaining secure
 // algorithms. No authentication is attempted with an unverified host key.
 algorithms:=[]string{ssh.KeyAlgoED25519}
 for _,a:=range ssh.SupportedAlgorithms().HostKeys {if a!=ssh.KeyAlgoED25519 {algorithms=append(algorithms,a)}}
 deadline:=time.Now().Add(60*time.Second)
 var conn net.Conn
 var sshConn ssh.Conn
 var chans <-chan ssh.NewChannel
 var reqs <-chan *ssh.Request
 var mismatch string
 for attempt:=0;attempt<3;attempt++ {
  for i:=0;i<40;i++ {
   conn,err=net.DialTimeout("tcp",cfg.Address,time.Second)
   if err==nil{break};time.Sleep(100*time.Millisecond)
  }
  if err!=nil{return fmt.Errorf("LOCAL_CLIENT")}
  fmt.Println("STAGE DNS_TCP")
  conn.SetDeadline(deadline)
  mismatch=""
  rejectedType:=""
  keyVerified:=false
  sshConn,chans,reqs,err=ssh.NewClientConn(conn,cfg.Address,&ssh.ClientConfig{
   User:cfg.User,Auth:[]ssh.AuthMethod{ssh.Password(cfg.Password)},HostKeyAlgorithms:algorithms,
   HostKeyCallback:func(_ string,_ net.Addr,key ssh.PublicKey)error{
    if subtle.ConstantTimeCompare([]byte(ssh.FingerprintSHA256(key)),[]byte(cfg.Fingerprint))!=1 {
     rejectedType=key.Type()
     switch rejectedType {case ssh.KeyAlgoED25519:mismatch="HOST_KEY_ED25519";case ssh.KeyAlgoRSA:mismatch="HOST_KEY_RSA";case ssh.KeyAlgoECDSA256,ssh.KeyAlgoECDSA384,ssh.KeyAlgoECDSA521:mismatch="HOST_KEY_ECDSA";default:mismatch="HOST_KEY_OTHER"}
     return fmt.Errorf("SSH host key mismatch")
    }
    keyVerified=true;fmt.Println("STAGE SSH_AUTH");return nil
   },
  })
  if err==nil{break}
  conn.Close()
  if mismatch!=""{
   remaining:=make([]string,0,len(algorithms))
   for _,a:=range algorithms {
    if a==rejectedType||rejectedType==ssh.KeyAlgoRSA&&(a==ssh.KeyAlgoRSASHA256||a==ssh.KeyAlgoRSASHA512){continue}
    remaining=append(remaining,a)
   }
   if len(remaining)==0||len(remaining)==len(algorithms)||attempt==2||time.Now().After(deadline){return fmt.Errorf("%s",mismatch)}
   algorithms=remaining;continue
  }
  message:=strings.ToLower(err.Error())
  if strings.Contains(message,"timeout")||strings.Contains(message,"deadline"){return fmt.Errorf("SSH_TIMEOUT")}
  if strings.Contains(message,"unable to authenticate")||strings.Contains(message,"no supported methods remain"){return fmt.Errorf("SSH_AUTH")}
  if keyVerified{return fmt.Errorf("SSH_AFTER_KEY")}
  if strings.Contains(message,"algorithm"){return fmt.Errorf("SSH_ALGORITHM")}
  if strings.Contains(message,"eof")||strings.Contains(message,"closed")||strings.Contains(message,"reset"){return fmt.Errorf("SSH_EOF")}
  return fmt.Errorf("SSH_HANDSHAKE")
 }
 if err!=nil{return fmt.Errorf("%s",mismatch)}
 defer conn.Close()
 conn.SetDeadline(time.Time{})
 client:=ssh.NewClient(sshConn,chans,reqs)
 defer client.Close()
 listener,err:=net.Listen("tcp4","127.0.0.1:0")
 if err!=nil{return fmt.Errorf("LOCAL_LISTENER")}
 defer listener.Close()
 go func(){client.Wait();listener.Close()}()
 fmt.Printf("READY %d\n",listener.Addr().(*net.TCPAddr).Port)
 slots:=make(chan struct{},32)
 for {
  local,err:=listener.Accept()
  if err!=nil{return fmt.Errorf("SSH_SESSION_CLOSED")}
  select {
   case slots<-struct{}{}:
    go func(){defer func(){<-slots}();forward(local,client,token)}()
   default: local.Close()
  }
 }
}

func forward(local net.Conn,client *ssh.Client,token []byte){
 defer local.Close()
 local.SetDeadline(time.Now().Add(20*time.Second))
 var auth [32]byte
 if _,err:=io.ReadFull(local,auth[:]);err!=nil||subtle.ConstantTimeCompare(auth[:],token)!=1{return}
 var n uint16
 if binary.Read(local,binary.BigEndian,&n)!=nil||n==0||n>512{return}
 dst:=make([]byte,n)
 if _,err:=io.ReadFull(local,dst);err!=nil{return}
 h,p,err:=net.SplitHostPort(string(dst))
 if err!=nil||h==""||p=="" {local.Write([]byte{1});return}
 remote,err:=client.Dial("tcp",string(dst))
 if err!=nil {local.Write([]byte{1});return}
 defer remote.Close()
 if _,err=local.Write([]byte{0});err!=nil{return}
 local.SetDeadline(time.Time{})
 done:=make(chan struct{})
 go func(){io.Copy(remote,local);if w,ok:=remote.(interface{CloseWrite()error});ok{w.CloseWrite()};close(done)}()
 io.Copy(local,remote)
 local.Close()
 remote.Close()
 <-done
}

func main(){
 // Ensure the Go runtime has an initialized secure random source.
 var probe [1]byte
 if _,err:=rand.Read(probe[:]);err!=nil{os.Exit(1)}
 if err:=run();err!=nil{fmt.Fprintln(os.Stderr,"ERROR "+err.Error());os.Exit(1)}
}
