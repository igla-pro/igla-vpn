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
 if err := json.NewDecoder(io.LimitReader(os.Stdin, 32768)).Decode(&cfg); err != nil { return err }
 token, err := base64.StdEncoding.DecodeString(cfg.Token)
 if err != nil || len(token) != 32 || cfg.User == "" || cfg.Password == "" || !strings.HasPrefix(cfg.Fingerprint,"SHA256:") { return fmt.Errorf("invalid configuration") }
 host, _, err := net.SplitHostPort(cfg.Address)
 if err != nil || host != "127.0.0.1" {return fmt.Errorf("invalid local endpoint")}
 var conn net.Conn
 for i:=0;i<40;i++ {
  conn,err=net.DialTimeout("tcp",cfg.Address,time.Second)
  if err==nil{break};time.Sleep(100*time.Millisecond)
 }
 if err != nil { return fmt.Errorf("DNSTT local client unavailable") }
 defer conn.Close()
 conn.SetDeadline(time.Now().Add(60*time.Second))
 sshConn, chans, reqs, err := ssh.NewClientConn(conn,cfg.Address,&ssh.ClientConfig{
  User:cfg.User, Auth:[]ssh.AuthMethod{ssh.Password(cfg.Password)},
  HostKeyCallback:func(_ string,_ net.Addr,key ssh.PublicKey)error{
   if subtle.ConstantTimeCompare([]byte(ssh.FingerprintSHA256(key)),[]byte(cfg.Fingerprint)) != 1 {return fmt.Errorf("SSH host key mismatch")}
   return nil
  },
 })
 if err != nil { return fmt.Errorf("SSH authentication or host key verification failed: %w",err) }
 conn.SetDeadline(time.Time{})
 client:=ssh.NewClient(sshConn,chans,reqs)
 defer client.Close()
 listener,err:=net.Listen("tcp4","127.0.0.1:0")
 if err!=nil{return err}
 defer listener.Close()
 go func(){client.Wait();listener.Close()}()
 fmt.Printf("READY %d\n",listener.Addr().(*net.TCPAddr).Port)
 slots:=make(chan struct{},32)
 for {
  local,err:=listener.Accept()
  if err!=nil{return err}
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
 if err:=run();err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
