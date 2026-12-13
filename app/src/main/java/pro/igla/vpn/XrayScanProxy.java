package pro.igla.vpn;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.BooleanSupplier;
import javax.net.ssl.*;
import org.json.*;

/** Per-session password-authenticated loopback SOCKS inlet for explicit speed measurements.
 * Measures actual bytes through the Xray outbound, not the excluded host UID's TUN.
 * No system proxy, no global Authenticator, no direct fallback. */
final class XrayScanProxy {
    private static final String HOST = "fsn1-speed.hetzner.com";
    private final int port;
    private static final java.util.concurrent.ScheduledExecutorService deadlines =
            java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t=new Thread(r,"xray-speed-deadline"); t.setDaemon(true); return t;
            });
    private Socket activeSocket;
    synchronized void cancel() {
        if(activeSocket!=null) try { activeSocket.close(); } catch(IOException ignored) {}
    }
    private synchronized void attach(Socket socket, BooleanSupplier cancelled) throws IOException {
        if(cancelled.getAsBoolean()) throw new IOException("cancelled");
        if(activeSocket!=null) throw new IOException("speed already running");
        activeSocket=socket;
    }
    private synchronized void detach(Socket socket) { if(activeSocket==socket) activeSocket=null; }
    private final String user = UUID.randomUUID().toString();
    private final String pass = UUID.randomUUID().toString();

    XrayScanProxy() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            port = socket.getLocalPort();
        }
    }

    String configure(String config) throws JSONException {
        JSONObject root = new JSONObject(config);
        JSONObject settings = new JSONObject().put("auth", "password").put("udp", false)
                .put("accounts", new JSONArray().put(new JSONObject().put("user", user).put("pass", pass)));
        root.getJSONArray("inbounds").put(new JSONObject().put("tag", "scan-socks")
                .put("listen", "127.0.0.1").put("port", port).put("protocol", "socks").put("settings", settings));
        return root.toString();
    }

    private static void expect(boolean value) throws IOException {
        if (!value) throw new IOException("invalid SOCKS response");
    }
    private static byte[] read(DataInputStream in, int n) throws IOException {
        byte[] data = new byte[n]; in.readFully(data); return data;
    }
    private void handshake(Socket socket) throws IOException {
        DataInputStream in = new DataInputStream(socket.getInputStream());
        OutputStream out = socket.getOutputStream();
        out.write(new byte[]{5,1,2}); out.flush();
        expect(in.readUnsignedByte()==5 && in.readUnsignedByte()==2);
        byte[] u = user.getBytes(StandardCharsets.US_ASCII), p = pass.getBytes(StandardCharsets.US_ASCII);
        out.write(1); out.write(u.length); out.write(u); out.write(p.length); out.write(p); out.flush();
        expect(in.readUnsignedByte()==1 && in.readUnsignedByte()==0);
        byte[] host = HOST.getBytes(StandardCharsets.US_ASCII);
        out.write(new byte[]{5,1,0,3}); out.write(host.length); out.write(host);
        out.write(new byte[]{1,(byte)187}); out.flush();
        expect(in.readUnsignedByte()==5 && in.readUnsignedByte()==0 && in.readUnsignedByte()==0);
        int type=in.readUnsignedByte();
        if(type==1) read(in,4); else if(type==4) read(in,16);
        else if(type==3) read(in,in.readUnsignedByte()); else throw new IOException("invalid SOCKS address");
        read(in,2);
    }
    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        while(out.size()<8192) {
            int b=in.read(); if(b<0) throw new EOFException();
            if(b=='\n') return out.toString("US-ASCII").replaceFirst("\\r$","");
            out.write(b);
        }
        throw new IOException("oversize HTTP header");
    }
    double download(int size, BooleanSupplier cancelled) throws Exception {
        if(size<=0 || size>TunTraffic.MANUAL_BYTES) throw new IllegalArgumentException("sample size");
        try(Socket raw=new Socket(Proxy.NO_PROXY)) {
            attach(raw,cancelled);
            java.util.concurrent.atomic.AtomicBoolean timedOut=new java.util.concurrent.atomic.AtomicBoolean();
            java.util.concurrent.ScheduledFuture<?> deadline=deadlines.schedule(()->{
                timedOut.set(true);
                try { raw.close(); } catch(IOException ignored) {}
            }, 15, java.util.concurrent.TimeUnit.SECONDS);
            try {
            raw.connect(new InetSocketAddress("127.0.0.1",port),3000);
            raw.setSoTimeout(5000);
            handshake(raw);
            if(cancelled.getAsBoolean()) throw new IOException("cancelled");
            SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
            try(SSLSocket tls=(SSLSocket)factory.createSocket(raw,HOST,443,true)) {
                SSLParameters params=tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(params);
                tls.setSoTimeout(5000);
                tls.startHandshake();
                String req="GET /100MB.bin HTTP/1.1\r\nHost: "+HOST+"\r\nRange: bytes=0-"+(size-1)
                        +"\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n";
                tls.getOutputStream().write(req.getBytes(StandardCharsets.US_ASCII));
                tls.getOutputStream().flush();
                BufferedInputStream in=new BufferedInputStream(tls.getInputStream());
                if(!line(in).matches("HTTP/1\\.[01] 206(?: .*)?")) throw new IOException("speed endpoint range unsupported");
                Map<String,String> headers=new HashMap<>();
                for(int i=0;;i++) {
                    if(i>=64) throw new IOException("too many HTTP headers");
                    String h=line(in); if(h.isEmpty()) break;
                    int k=h.indexOf(':'); if(k<=0) throw new IOException("invalid HTTP header");
                    headers.put(h.substring(0,k).toLowerCase(Locale.ROOT),h.substring(k+1).trim());
                }
                if(!String.valueOf(size).equals(headers.get("content-length"))
                        || !String.valueOf(headers.get("content-range")).matches("bytes 0-"+(size-1)+"/(?:100000000|104857600)")
                        || headers.containsKey("transfer-encoding")
                        || !"identity".equalsIgnoreCase(headers.getOrDefault("content-encoding","identity")))
                    throw new IOException("speed endpoint range unsupported");
                long start=System.nanoTime();
                byte[] buffer=new byte[8192]; int total=0;
                while(total<size) {
                    if(cancelled.getAsBoolean()) throw new IOException("cancelled");
                    int n=in.read(buffer,0,Math.min(buffer.length,size-total));
                    if(n<0) throw new IOException("speed sample truncated");
                    total+=n;
                }
                return TunTraffic.mbps(total,Math.max(1,(System.nanoTime()-start)/1_000_000L));
            }
            } catch(IOException failure) {
                if(timedOut.get()) throw new SocketTimeoutException("speed timeout");
                throw failure;
            } finally { deadline.cancel(false); detach(raw); }
        }
    }
}
