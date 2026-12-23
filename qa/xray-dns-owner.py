import json, socket, socketserver, struct, subprocess, sys, tempfile, threading, time
def read(s,n):
    b=b''
    while len(b)<n:
        c=s.recv(n-len(b))
        if not c: raise EOFError()
        b+=c
    return b
def fixture(port, ip):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            s=self.request
            q=read(s,struct.unpack('!H',read(s,2))[0])
            a=q[:2]+bytes.fromhex('81800001000100000000')+q[12:]+bytes.fromhex('c00c000100010000003c0004')+socket.inet_aton(ip)
            s.sendall(struct.pack('!H',len(a))+a)
    server=socketserver.ThreadingTCPServer(('127.0.0.1',port),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    return server
def query(user):
    with socket.create_connection(('127.0.0.1',10809),timeout=5) as s:
        s.sendall(b'\x05\x01\x02'); assert read(s,2)==b'\x05\x02'
        u=user.encode(); s.sendall(bytes([1,len(u)])+u+b'\x01p'); assert read(s,2)==b'\x01\x00'
        s.sendall(bytes.fromhex('050100017f0000010035'))
        h=read(s,4); assert h[1]==0,h
        read(s,{1:4,4:16}[h[3]]+2)
        q=bytes.fromhex('123401000001000000000000')+b'\x04test\x07example\x00'+bytes.fromhex('00010001')
        s.sendall(struct.pack('!H',len(q))+q)
        a=read(s,struct.unpack('!H',read(s,2))[0])
        return socket.inet_ntoa(a[-4:])
servers=[fixture(15301,'192.0.2.1'),fixture(15302,'192.0.2.2')]
def outbound(tag,port):
    return {'tag':tag,'protocol':'dns','settings':{'rewriteNetwork':'tcp','rewriteAddress':'127.0.0.1','rewritePort':port,'rules':[{'action':'direct'}]}}
config={'log':{'loglevel':'debug'},'dns':{'servers':['localhost']},'inbounds':[{'tag':'tun','listen':'127.0.0.1','port':10809,'protocol':'socks','settings':{'auth':'password','accounts':[{'user':u,'pass':'p'} for u in ['igla-app:com.android.chrome','igla-app:unknown']]}}],'outbounds':[outbound('dns-vpn',15301),outbound('dns-direct',15302)],'routing':{'rules':[{'type':'field','inboundTag':['tun'],'user':['igla-app:com.android.chrome'],'port':'53','network':'tcp,udp','outboundTag':'dns-direct'},{'type':'field','inboundTag':['tun'],'port':'53','outboundTag':'dns-vpn'}]}}
with tempfile.TemporaryDirectory() as d:
    p=d+'/config.json'
    with open(p,'w') as f: json.dump(config,f)
    subprocess.run([sys.argv[1],'run','-test','-config',p],check=True)
    proc=subprocess.Popen([sys.argv[1],'run','-config',p])
    try:
        time.sleep(2)
        for user,expected in [('igla-app:com.android.chrome','192.0.2.2'),('igla-app:unknown','192.0.2.1'),('igla-app:com.android.chrome','192.0.2.2')]:
            actual=query(user)
            print(user,actual,flush=True)
            assert actual==expected,(user,actual,expected)
        print('PASS: independent DNS forwarding with synthetic user metadata')
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        for server in servers: server.shutdown()
