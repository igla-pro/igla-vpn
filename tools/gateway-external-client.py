#!/usr/bin/env python3
"""igLA external client diagnostic. Linux only; never run in the host namespace.
Install the restrictive firewall before connecting the dedicated Wi-Fi adapter.
The phone may still send *synthetic* probes through mobile fallback.
No user traffic, arbitrary URLs, system DNS, proxies, or unverified TLS.
"""
import argparse, errno, http.client, ipaddress, json, os, re, secrets, socket
import ssl, struct, subprocess, time

CONTROL = "198.51.100.42"
V4, V6 = "1.1.1.1", "2606:4700:4700::1111"
HOST, SPEED = "cloudflare-dns.com", "speed.cloudflare.com"
SIZE = 262144
NS = "iglaqa"
TABLE = "iglaqa_test"

def sh(*args, check=True, input=None):
    return subprocess.run(args, input=input, text=True, check=check, capture_output=True)

def public_v4(s):
    try:
        ip = ipaddress.IPv4Address(s)
        return ip.is_global and not ip.is_multicast and str(ip) == s
    except ValueError:
        return False

def namespace(iface, prepare=False):
    if os.geteuid() != 0 or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", iface):
        raise RuntimeError("Run as root with the dedicated interface name")
    if sh("ip", "netns", "identify", str(os.getpid())).stdout.strip() != NS:
        raise RuntimeError("Refusing host namespace: use ip netns exec iglaqa")
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("Refusing initial network namespace")
    links = json.loads(sh("ip", "-j", "link", "show").stdout)
    if {x["ifname"] for x in links} != {"lo", iface}:
        raise RuntimeError("Namespace must contain exactly lo and the dedicated Wi-Fi adapter")
    target = next(x for x in links if x["ifname"] == iface)
    if prepare and "UP" in target["flags"]:
        raise RuntimeError("Prepare while the adapter is DOWN, before Wi-Fi association")
    if not prepare and "UP" not in target["flags"]:
        raise RuntimeError("Connect the isolated adapter before --run")

def nft_rules(iface, replace):
    prefix = f"delete table inet {TABLE}\n" if replace else ""
    return prefix + f"""table inet {TABLE} {{
 set speed4 {{ type ipv4_addr; }}
 chain output {{
  type filter hook output priority -100; policy drop;
  oifname "lo" accept
  oifname "{iface}" ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept
  oifname "{iface}" udp sport 68 udp dport 67 accept
  oifname "{iface}" ip daddr {CONTROL} udp dport {{ 41601, 41602, 41701, 41702 }} accept
  oifname "{iface}" ip daddr {V4} tcp dport {{ 53, 443 }} accept
  oifname "{iface}" ip daddr {V4} udp dport 53 accept
  oifname "{iface}" ip daddr @speed4 tcp dport 443 accept
  oifname "{iface}" ip6 daddr {V6} tcp dport 443 accept
  oifname "{iface}" ip6 daddr {V6} udp dport 53 accept
  oifname "{iface}" meta l4proto ipv6-icmp icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept
 }}
 chain input {{
  type filter hook input priority -100; policy drop;
  iifname "lo" accept
  iifname "{iface}" ct state established,related accept
  iifname "{iface}" udp sport 67 udp dport 68 accept
  iifname "{iface}" meta l4proto ipv6-icmp icmpv6 type {{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept
 }}
 chain forward {{
  type filter hook forward priority -100; policy drop;
 }}
}}
"""

def install(iface, prepare):
    namespace(iface, prepare)
    existing = sh("nft", "list", "table", "inet", TABLE, check=False).returncode == 0
    if not prepare and not existing:
        raise RuntimeError("Missing guard: disconnect, run --prepare before association")
    # Atomic replacement within the isolated namespace; never open the filter.
    sh("nft", "-f", "-", input=nft_rules(iface, existing))
    print("CLIENT_GUARD_INSTALLED namespace=iglaqa only_test_destinations=true", flush=True)

def speed_allow(ip=None):
    command = f"flush set inet {TABLE} speed4\n"
    if ip is not None:
        if not public_v4(ip):
            raise RuntimeError("Invalid speed endpoint")
        command += f"add element inet {TABLE} speed4 {{ {ip} }}\n"
    sh("nft", "-f", "-", input=command)

def sock_to(ip, port, timeout=4):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return s
    except BaseException:
        s.close()
        raise

class FixedHTTPS(http.client.HTTPSConnection):
    def __init__(self, ip, host, timeout=7):
        super().__init__(host, port=443, timeout=timeout, context=ssl.create_default_context())
        self.ip = ip
    def connect(self):
        raw = sock_to(self.ip, 443, self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise

def http(ip, host, method, path, data=None, limit=16384):
    conn = FixedHTTPS(ip, host)
    try:
        conn.connect()
        start = time.monotonic()
        headers = {"Connection": "close", "Accept-Encoding": "identity"}
        if data is not None:
            headers["Content-Type"] = "application/octet-stream"
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        if r.status != 200:
            raise RuntimeError(f"HTTP status {r.status}")
        body = r.read(limit + 1)
        if len(body) > limit:
            raise RuntimeError("Response limit")
        return body, max(1, round((time.monotonic()-start)*1000))
    finally:
        conn.close()

def trace(ip):
    body, _ = http(ip, HOST, "GET", "/cdn-cgi/trace")
    address = next((x[3:].strip() for x in body.decode("ascii").splitlines() if x.startswith("ip=")), "")
    parsed = ipaddress.ip_address(address)
    if parsed.version != (6 if ":" in ip else 4):
        raise RuntimeError("Wrong egress address family")
    return str(parsed)

def question():
    return secrets.token_bytes(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"

def dns_valid(q, r):
    return (len(q)+12 <= len(r) <= 4096 and r[:2] == q[:2] and
            r[2]&128 and not r[2]&2 and not r[3]&15 and
            r[4:6] == b"\x00\x01" and r[6:8] != b"\x00\x00" and r[12:len(q)] == q[12:])

def recv_exact(s, n):
    out = bytearray()
    while len(out) < n:
        part = s.recv(n-len(out))
        if not part:
            raise EOFError()
        out.extend(part)
    return bytes(out)

def udp_reply(ip, q, timeout=2.5):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((ip, 53))
        s.send(q)
        return s.recv(4096)

def dns(tcp):
    q = question()
    if tcp:
        with sock_to(V4, 53) as s:
            s.sendall(struct.pack("!H",len(q))+q)
            n = struct.unpack("!H",recv_exact(s,2))[0]
            if n > 4096:
                raise RuntimeError("DNS size")
            r = recv_exact(s,n)
    else:
        r = udp_reply(V4,q)
    if not dns_valid(q,r):
        raise RuntimeError("DNS mismatch")
    return True

def v6_check():
    if sh("ip", "-6", "route", "get", V6, check=False).returncode:
        return "NO_ROUTE"
    # Successful TLS or a UDP reply is a negative-test failure. A failed TLS
    # handshake is not proof of zero TCP packets. Do not claim an IPv6 leak proof.
    try:
        c=FixedHTTPS(V6,HOST,3)
        try:
            c.connect()
        finally:
            c.close()
        return "LEAK"
    except (OSError,ssl.SSLError,RuntimeError):
        pass
    try:
        udp_reply(V6,question(),1.8)
        return "LEAK"
    except (OSError,ssl.SSLError,RuntimeError):
        return "NO_TLS_NO_DNS"

def speed_down(ip):
    b, ms = http(ip,SPEED,"GET",f"/__down?bytes={SIZE}",limit=SIZE)
    if len(b) != SIZE:
        raise RuntimeError("Download size mismatch")
    return len(b),ms

def speed_up(ip):
    data = secrets.token_bytes(SIZE)
    _, ms = http(ip,SPEED,"POST","/__up",data,limit=8192)
    return len(data),ms

def after_stop():
    # Actual TCP connection or ANY DNS reply is treated as a failure after
    # native shutdown. This only samples the fixed endpoints, not every flow.
    try:
        with sock_to(V4,443,2.0):
            return False
    except OSError as e:
        if e.errno not in (None,errno.ETIMEDOUT,errno.ECONNREFUSED,errno.EHOSTUNREACH,errno.ENETUNREACH,errno.ECONNRESET):
            raise
    try:
        udp_reply(V4,question(),1.8)
        return False
    except OSError as e:
        if e.errno not in (None,errno.ETIMEDOUT,errno.ECONNREFUSED,errno.EHOSTUNREACH,errno.ENETUNREACH,errno.ECONNRESET):
            raise
    return True

def exchange(s, text):
    s.send(text.encode("ascii"))
    return s.recv(512).decode("ascii")

def stage(port, name):
    print(f"=== {name} ===",flush=True)
    nonce=secrets.token_hex(16)
    challenge=None
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.connect((CONTROL,port));s.settimeout(0.8)
        end=time.monotonic()+95
        while time.monotonic()<end:
            try:
                fields=exchange(s,"HELLO:"+nonce).split(":")
                if len(fields)==4 and fields[0]=="READY" and fields[1]==nonce and re.fullmatch(r"[0-9a-f]{32}",fields[2]) and public_v4(fields[3]):
                    challenge,speed=fields[2:]
                    break
            except (OSError,UnicodeError):
                pass
            time.sleep(0.15)
        if challenge is None:
            raise RuntimeError("No nonce-matched READY from core")
        speed_allow(speed)
        mask=0;ip="unknown";down=up=dm=um=0;v6="ERROR"
        try:
            ip=trace(V4);mask|=1;print("HTTPS IPv4 "+ip,flush=True)
        except Exception as e:
            print("HTTPS FAIL "+type(e).__name__,flush=True)
        for bit,tcp in ((2,False),(4,True)):
            try:
                dns(tcp);mask|=bit;print("DNS "+("TCP" if tcp else "UDP")+" PASS",flush=True)
            except Exception as e:
                print("DNS FAIL "+type(e).__name__,flush=True)
        try:
            down,dm=speed_down(speed);mask|=8;print(f"download sample Mbps={down*8/dm/1000:.2f} bytes={down}",flush=True)
        except Exception as e:
            print("DOWNLOAD FAIL "+type(e).__name__,flush=True)
        try:
            up,um=speed_up(speed);mask|=16;print(f"upload sample Mbps={up*8/um/1000:.2f} bytes={up}",flush=True)
        except Exception as e:
            print("UPLOAD FAIL "+type(e).__name__,flush=True)
        try:
            v6=v6_check()
        except Exception as e:
            print("IPV6 FAIL "+type(e).__name__,flush=True)
        print("IPV6 "+v6,flush=True)
        done=f"DONE:{nonce}:{challenge}:{ip}:{mask}:{down}:{up}:{dm}:{um}:{v6}"
        ack=False
        for _ in range(5):
            try:
                if exchange(s,done)==f"ACK:{nonce}:{challenge}":
                    ack=True
                    break
            except (OSError,UnicodeError):
                pass
        if not ack:
            raise RuntimeError("No DONE acknowledgement")
    # Keep the restrictive firewall installed across both cores and shutdown.
    speed_allow()
    time.sleep(3.2)
    stop=after_stop()
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.connect((CONTROL,port+1))
        marker=f"STOP:{nonce}:{challenge}:{'OK' if stop else 'LEAK'}".encode("ascii")
        for _ in range(3):
            try:
                s.send(marker)
            except OSError:
                pass
            time.sleep(0.15)
    print(f"{name} mask={mask} after_stop={stop}",flush=True)
    return mask==31 and v6 in ("NO_ROUTE","NO_TLS_NO_DNS") and stop

def self_test():
    q=question()
    r=q[:2]+b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"+q[12:]+bytes(16)
    assert dns_valid(q,r) and not dns_valid(q,b"\x00\x00")
    assert public_v4("1.1.1.1") and not public_v4(CONTROL) and not public_v4("127.0.0.1")
    rules=nft_rules("wlan0",True)
    assert "policy drop" in rules and "delete table inet iglaqa_test" in rules and "speed4" in rules
    print("CLIENT_SELF_TEST_OK")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--iface")
    action=p.add_mutually_exclusive_group(required=True)
    action.add_argument("--prepare",action="store_true")
    action.add_argument("--run",action="store_true")
    action.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        self_test();return
    if not a.iface:
        p.error("--iface required")
    install(a.iface,a.prepare)
    if a.prepare:
        print("Guard active. Now associate Wi-Fi and acquire DHCP in this namespace.",flush=True)
        return
    try:
        x=stage(41601,"Xray")
        y=stage(41701,"sing-box") if x else False
        print(f"CLIENT_RESULT Xray={x} singBox={y}; inspect phone cleanup report",flush=True)
        if not (x and y):
            raise SystemExit(2)
    finally:
        # Do not remove the isolation firewall, even on failure.
        speed_allow()
        print("Keep the firewall until the Wi-Fi adapter is disconnected.",flush=True)

if __name__=="__main__":
    main()
