"""Offline native startup and SCM_RIGHTS contract regression tests."""
import array
import contextlib
import pathlib
import re
import shlex
import socket
import struct
import subprocess
import sys
import tempfile
import time

binary = str(pathlib.Path(sys.argv[1]).resolve())
source = pathlib.Path(sys.argv[2]).read_text()
catalog = source.split('static final String BUNDLED=String.join(', 1)[1].split(');', 1)[0]
presets = re.findall(r'^\s*"(-[^"]+)"', catalog, re.M)
assert len(presets) == 59 and len(set(presets)) == 59, len(presets)

def read_exact(sock, n):
    data = b''
    while len(data) < n:
        part = sock.recv(n-len(data))
        if not part:
            raise EOFError('short SOCKS response')
        data += part
    return data

def listener(family=socket.AF_INET):
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(2)
    if family == socket.AF_INET:
        sock.bind(('127.0.0.1', 0))
        sock.listen()
    return sock

@contextlib.contextmanager
def running(args):
    with listener() as reserve:
        port = reserve.getsockname()[1]
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen([binary,'--ip','127.0.0.1','--port',str(port),
                                 '--no-udp','--max-conn','16',*args],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic()+3
            while True:
                if proc.poll() is not None:
                    raise RuntimeError('native exited at startup')
                try:
                    client = socket.create_connection(('127.0.0.1',port), timeout=.15)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(.025)
            with client:
                client.settimeout(2)
                client.sendall(b'\x05\x01\x00')
                assert read_exact(client,2)==b'\x05\x00'
                yield client
        except BaseException:
            log.seek(0)
            print(log.read().decode(errors='replace'), file=sys.stderr)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

for i, raw in enumerate(presets, 1):
    try:
        with running(shlex.split(raw.replace('{sni}','example.org'))):
            pass
    except Exception as err:
        raise RuntimeError(f'Preset #{i}: {raw}') from err
print('PASS: 59/59 native preset startup + SOCKS handshake', flush=True)

# Same FD request and ACK contract as Android ProtectBridge; local only.
for ack in (True, False):
    with tempfile.TemporaryDirectory() as tmp, listener() as target, listener(socket.AF_UNIX) as bridge:
        path = str(pathlib.Path(tmp)/'s')
        bridge.bind(path)
        bridge.listen()
        port = target.getsockname()[1]
        with running(['--protect-path',path]) as client:
            client.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01'+struct.pack('!H',port))
            with bridge.accept()[0] as peer:
                peer.settimeout(2)
                data, anc, flags, _ = peer.recvmsg(1, socket.CMSG_SPACE(array.array('i').itemsize))
                fds = array.array('i')
                for level, typ, payload in anc:
                    if level==socket.SOL_SOCKET and typ==socket.SCM_RIGHTS:
                        fds.frombytes(payload[:len(payload)-len(payload)%fds.itemsize])
                assert data==b'1' and len(fds)==1 and not flags & socket.MSG_CTRUNC
                with socket.socket(fileno=fds[0]) as fd:
                    assert fd.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==socket.SOCK_STREAM
                    if ack:
                        peer.sendall(b'\x01')
            if ack:
                with target.accept()[0] as upstream:
                    upstream.settimeout(2)
                    reply = read_exact(client,4)
                    assert reply[:3]==b'\x05\x00\x00'
                    read_exact(client, 6 if reply[3]==1 else 18)
                    client.sendall(b'local-echo')
                    assert read_exact(upstream,10)==b'local-echo'
                    upstream.sendall(b'local-echo')
                    assert read_exact(client,10)==b'local-echo'
            else:
                try:
                    upstream, _ = target.accept()
                except socket.timeout:
                    pass
                else:
                    upstream.close()
                    raise AssertionError('Connected without protect ACK')
print('PASS: SCM_RIGHTS FD, ACK and fail closed on missing ACK; local echo', flush=True)
