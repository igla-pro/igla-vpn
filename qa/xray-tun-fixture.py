"""Loopback-only SOCKS5 fixture, with bounded relay and intentional speed timeout."""
import socket
import socketserver
import struct
import select
import threading
import time
import os
import ssl

TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLS.load_cert_chain(os.path.join(os.environ['RUNNER_TEMP'],'qa-tun.crt'),os.path.join(os.environ['RUNNER_TEMP'],'qa-tun.key'))

SPEED_HOSTS = {"fsn1-speed.hetzner.com", "nbg1-speed.hetzner.com", "hel1-speed.hetzner.com"}
ALLOWED = {"www.google.com", "www.cloudflare.com", "www.gstatic.com"} | SPEED_HOSTS
SPEED_RETRY_LOCK = threading.Lock()
SPEED_RETRY_COUNT = 0
RECOVERY_LOCK = threading.Lock()
RECOVERY_FAILED = set()

def readn(sock, n):
    result = bytearray()
    while len(result) < n:
        chunk = sock.recv(n-len(result))
        if not chunk:
            raise EOFError()
        result.extend(chunk)
    return bytes(result)

def dns_reply(query, octet):
    # Strictly synthetic A records. Never relay DNS to a public resolver.
    if len(query)<17: raise EOFError()
    i=12
    labels=[]
    while query[i]:
        n=query[i];i+=1
        labels.append(query[i:i+n].decode("ascii"));i+=n
    end=i+5
    if end>len(query):raise EOFError()
    name=".".join(labels)
    print(f"DNS_FIXTURE path={octet} name={name}",flush=True)
    if name.endswith(".matrix.example"):
        qtype=struct.unpack("!H",query[i+1:i+3])[0]
        case=name.split(".")[0]
        print(f"MATRIX_DNS path={octet} name={name} type={qtype}",flush=True)
        if case=="timeout":
            time.sleep(8)
            return None
        rcode=3 if case=="nx" else 0
        # Both families have a matching and a nonmatching address. The
        # first address is deliberately outside the synthetic blocked set.
        octets=[] if rcode else ([90,71] if case in ("multi","hit","priority") else [90])
        addresses=([socket.inet_pton(socket.AF_INET,f"192.0.2.{n}") for n in octets] if qtype==1 else
                   [socket.inet_pton(socket.AF_INET6,f"2001:db8::{n}") for n in octets] if qtype==28 else [])
        answer=b"".join(b'\xc0\x0c'+struct.pack("!HHIH",qtype,1,30,len(addr))+addr for addr in addresses)
        return query[:2]+struct.pack("!HHHHH",0x8180|rcode,1,len(addresses),0,0)+query[12:end]+answer
    header=query[:2]+b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00'
    answer=b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04'+bytes([192,0,2,octet])
    return header+query[12:end]+answer

def dns_tcp(s, octet):
    s.settimeout(10)
    size=struct.unpack("!H",readn(s,2))[0]
    reply=dns_reply(readn(s,size),octet)
    if reply is not None:
        s.sendall(struct.pack("!H",len(reply))+reply)

def share_udp(s, listener):
    # Only reserved test destinations, no public UDP forwarding.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.bind(("127.0.0.1",0))
        s.sendall(b'\x05\x00\x00\x01'+socket.inet_aton("10.0.2.2")+struct.pack("!H",u.getsockname()[1]))
        peer=None
        end=time.monotonic()+30
        while time.monotonic()<end:
            ready,_,_=select.select([s,u],[],[],1)
            if s in ready:return
            if u not in ready:continue
            data,src=u.recvfrom(16385)
            if peer is not None and peer!=src:continue
            if len(data)<11 or data[:3]!=b'\0\0\0':continue
            atyp=data[3]
            if atyp==1: off=8; host=socket.inet_ntop(socket.AF_INET,data[4:off])
            elif atyp==4 and len(data)>=23: off=20; host=socket.inet_ntop(socket.AF_INET6,data[4:off])
            else:continue
            port=struct.unpack("!H",data[off:off+2])[0];body=data[off+2:]
            if host=="198.51.100.53" and port==53:
                reply=dns_reply(body,71)
                if reply is None:continue
                print("SHARE_UDP_DNS_FIXTURE PASS",flush=True)
            elif host in ("198.51.100.42","2001:db8::42") and port==12345 and body==b"igla-udp":
                reply=b"igla-udp-ok"
                print(f"SHARE_UDP_FIXTURE PASS target={host}",flush=True)
            else:continue
            peer=src
            u.sendto(data[:off+2]+reply,src)

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(15)
        try:
            listener = self.server.server_address[1]
            with RECOVERY_LOCK:
                failed = listener in RECOVERY_FAILED
            if failed:
                print(f"RECOVERY_PRIMARY_REJECT port={listener}",flush=True)
                return
            if listener == 1084:
                print("PREFLIGHT_REJECT_FIXTURE",flush=True)
                return
            if listener == 1085:
                print("PREFLIGHT_STALL_FIXTURE",flush=True)
                time.sleep(12)
                return
            if listener == 1083:
                # Loopback test-only VLESS TCP, no authentication material
                # other than the fixed synthetic test UUID. No public listener.
                import uuid
                if readn(s, 1) != b'\x00' or readn(s, 16) != uuid.UUID('c05badbe-df6d-4bd9-841d-71bbf05db5ad').bytes:
                    return
                readn(s, readn(s, 1)[0])  # optional VLESS addons
                if readn(s, 1) != b'\x01':  # only TCP CONNECT
                    return
                port = struct.unpack("!H", readn(s, 2))[0]
                atyp = readn(s, 1)[0]
                if atyp == 1:
                    host = socket.inet_ntop(socket.AF_INET, readn(s, 4))
                elif atyp == 2:
                    host = readn(s, readn(s, 1)[0]).decode("ascii")
                elif atyp == 3:
                    host = socket.inet_ntop(socket.AF_INET6, readn(s, 16))
                else:
                    return
                ok = b'\x00\x00'
                # Only the deterministic reserved HTTPS target is accepted.
                if host != "198.51.100.42" or port != 443:
                    return
                print("VLESS TCP handshake PASS", flush=True)
            else:
                version, n = readn(s, 2)
                if version != 5 or 0 not in readn(s, n):
                    return
                s.sendall(b'\x05\x00')
                version, cmd, _, atyp = readn(s, 4)
                if version != 5 or cmd not in (1,3):
                    return
                if atyp == 1:
                    host = socket.inet_ntop(socket.AF_INET, readn(s, 4))
                elif atyp == 4:
                    host = socket.inet_ntop(socket.AF_INET6, readn(s, 16))
                elif atyp == 3:
                    host = readn(s, readn(s, 1)[0]).decode("ascii")
                else:
                    return
                port = struct.unpack("!H", readn(s, 2))[0]
                ok = b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00'
                if cmd==3:
                    share_udp(s,listener)
                    return
            print(f"port={listener} target={host}:{port}", flush=True)
            if listener == 1088:
                # Test-only first hop; it can reach exactly one local exit.
                if host != "10.0.2.2" or port != 1083:
                    return
                with socket.create_connection(("127.0.0.1",1083), timeout=8) as remote:
                    s.sendall(ok)
                    print("CHAIN_ENTRY_TO_EXIT PASS",flush=True)
                    while True:
                        ready,_,_ = select.select([s,remote],[],[],10)
                        if not ready:
                            return
                        for src in ready:
                            data=src.recv(65536)
                            if not data:
                                return
                            (remote if src is s else s).sendall(data)
                return
            if host=="198.51.100.53" and port==53:
                s.sendall(ok)
                dns_tcp(s,71)
                return
            # Reserved destination: only the proxy can return these bytes.
            if host in ("198.51.100.42", "2001:db8::42", "192.0.2.90", "192.0.2.71", "2001:db8::90", "2001:db8::71") and port == 80:
                s.sendall(ok)
                request = bytearray()
                while b'\r\n\r\n' not in request and len(request) < 8192:
                    chunk = s.recv(4096)
                    if not chunk:
                        return
                    request.extend(chunk)
                path = bytes(request).split(b' ')[1]
                print(f"TUN target={host} path={path.decode('ascii')}", flush=True)
                if path.startswith(b'/geo-') or path.startswith(b'/matrix-'):
                    s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nGEO_PROXY_OK')
                    print(f"GEO_PROXY_FIXTURE target={host} path={path.decode('ascii')}",flush=True)
                    if listener in (1089,1090) and path.startswith(b'/geo-recovery-trip-'):
                        with RECOVERY_LOCK:
                            RECOVERY_FAILED.add(listener)
                        print(f"RECOVERY_PRIMARY_TRIPPED port={listener}",flush=True)
                    return
                if path == b'/stall':
                    s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n')
                    time.sleep(8)
                    return
                if path == b'/sample':
                    size = 1048576
                    s.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n'.encode())
                    for _ in range(128):
                        s.sendall(b'Q' * 8192)
                        time.sleep(0.005)
                    print(f"TUN sent={size} target={host}", flush=True)
                return
            if host == "198.51.100.42" and port == 443:
                s.sendall(ok)
                with TLS.wrap_socket(s, server_side=True) as t:
                    request = bytearray()
                    while b'\r\n\r\n' not in request and len(request) < 8192:
                        chunk = t.recv(4096)
                        if not chunk:
                            return
                        request.extend(chunk)
                    header = request.decode('ascii').lower()
                    if header.startswith('get /check '):
                        t.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK')
                        print(f'TLS TUN check port={listener}',flush=True)
                        return
                    ranges = {262144, 1048576}
                    size = next((n for n in ranges if f'range: bytes=0-{n-1}\r\n' in header), None)
                    if size is None:
                        raise OSError("unexpected range")
                    t.sendall(f'HTTP/1.1 206 Partial Content\r\nContent-Length: {size}\r\nContent-Range: bytes 0-{size-1}/104857600\r\nConnection: close\r\n\r\n'.encode())
                    if listener == 1087:
                        global SPEED_RETRY_COUNT
                        with SPEED_RETRY_LOCK:
                            SPEED_RETRY_COUNT += 1
                            attempt = SPEED_RETRY_COUNT
                        if attempt % 2 == 1:
                            print("BATCH_SPEED_RETRY_FIRST_FAIL",flush=True)
                            # Valid headers followed by a deterministic short body.
                            # A graceful TLS close makes the bytes observable before EOF.
                            for _ in range(4):
                                t.sendall(b'Q'*8192)
                                time.sleep(.01)
                            print("BATCH_SPEED_RETRY_PARTIAL bytes=32768",flush=True)
                            try:
                                t.settimeout(2)
                                raw=t.unwrap()
                                raw.close()
                            except (OSError,EOFError):
                                pass
                            return
                        print("BATCH_SPEED_RETRY_SECOND_PASS",flush=True)
                    if listener == 1086:
                        print("BATCH_SPEED_DELAY_3S",flush=True)
                        time.sleep(3)
                    if listener == 1082:
                        print(f"TLS TUN speed timeout port={listener}",flush=True)
                        time.sleep(14)
                        return
                    for _ in range(size//8192):
                        t.sendall(b'Q'*8192)
                        time.sleep(.005)
                    print(f"TLS TUN speed port={listener} bytes={size}",flush=True)
                    # Complete the TLS stream gracefully on successful samples.
                    # The intentional first truncated response above stays truncated.
                    try:
                        t.settimeout(2)
                        raw=t.unwrap()
                        raw.close()
                    except (OSError,EOFError):
                        pass
                return
            if host.lower() not in ALLOWED or port != 443:
                s.sendall(b'\x05\x02'+ok[2:])
                return
            if listener == 1082 and host.lower() in SPEED_HOSTS:
                s.sendall(ok)
                time.sleep(20)
                return
            with socket.create_connection((host,port), timeout=8) as remote:
                s.sendall(ok)
                for sock in (s,remote):
                    sock.settimeout(10)
                end = time.monotonic()+45
                while time.monotonic()<end:
                    ready,_,_ = select.select([s,remote],[],[],5)
                    if not ready:
                        continue
                    for src in ready:
                        data=src.recv(65536)
                        if not data:
                            return
                        (remote if src is s else s).sendall(data)
        except (OSError, EOFError, UnicodeError) as e:
            print(type(e).__name__, flush=True)

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

servers = [Server(("127.0.0.1",p), Handler) for p in (1081,1082,1083,1084,1085,1086,1087,1088,1089,1090)]
for server in servers:
    threading.Thread(target=server.serve_forever,daemon=True).start()
class DirectHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            req = bytearray()
            while b'\r\n\r\n' not in req and len(req)<8192:
                chunk=self.request.recv(4096)
                if not chunk: return
                req.extend(chunk)
            path=bytes(req).split(b' ')[1]
            self.request.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nDIRECT_OK')
            print(f"DIRECT_ROUTING_FIXTURE port={self.server.server_address[1]}",flush=True)
            if path.startswith(b'/geo-'):
                print(f"GEO_DIRECT_FIXTURE port={self.server.server_address[1]} path={path.decode('ascii')}",flush=True)
        except OSError:
            pass
direct_servers=[Server(("127.0.0.1",p),DirectHandler) for p in (18080,18081)]
for server in direct_servers:
    threading.Thread(target=server.serve_forever,daemon=True).start()
class DomesticDnsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try: dns_tcp(self.request,72)
        except (OSError,EOFError,IndexError,UnicodeError):pass
domestic_dns=Server(("127.0.0.1",15353),DomesticDnsHandler)
threading.Thread(target=domestic_dns.serve_forever,daemon=True).start()
class UdpEchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if data == b"IGLA-QA-UDP":
            sock.sendto(data, self.client_address)
            print("DIRECT_UDP_ECHO", flush=True)
udp_echo=socketserver.ThreadingUDPServer(("127.0.0.1",18082),UdpEchoHandler)
threading.Thread(target=udp_echo.serve_forever,daemon=True).start()
print("fixture ready",flush=True)
threading.Event().wait()
