package pro.igla.vpn;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import okhttp3.Call;
import okhttp3.Credentials;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.json.*;

/** Authenticated per-session loopback HTTP CONNECT inlet. All measured bytes
 * travel through the active Xray outbound. Never use a direct connection or
 * a process-wide Authenticator. Let OkHttp handle TLS, SNI and HTTP framing. */
final class XrayScanProxy {
    private static final String URL = "https://fsn1-speed.hetzner.com/100MB.bin";
    private final int port;
    private final String user=UUID.randomUUID().toString();
    private final String pass=UUID.randomUUID().toString();
    private final OkHttpClient client;
    private Call activeCall;
    private boolean closed;

    XrayScanProxy() throws IOException {
        try(ServerSocket socket=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))) {
            port=socket.getLocalPort();
        }
        client=new OkHttpClient.Builder()
                .proxy(new Proxy(Proxy.Type.HTTP,new InetSocketAddress("127.0.0.1",port)))
                .proxyAuthenticator((route,response)-> {
                    if(response.request().header("Proxy-Authorization")!=null) return null;
                    return response.request().newBuilder()
                        .header("Proxy-Authorization",Credentials.basic(user,pass)).build();
                })
                .followRedirects(false).followSslRedirects(false)
                .retryOnConnectionFailure(false)
                .connectTimeout(5,TimeUnit.SECONDS)
                .readTimeout(5,TimeUnit.SECONDS)
                .writeTimeout(5,TimeUnit.SECONDS)
                .callTimeout(15,TimeUnit.SECONDS)
                .build();
    }

    String configure(String config) throws JSONException {
        JSONObject root=new JSONObject(config);
        JSONObject settings=new JSONObject().put("allowTransparent",false)
                .put("accounts",new JSONArray().put(new JSONObject().put("user",user).put("pass",pass)));
        root.getJSONArray("inbounds").put(new JSONObject().put("tag","scan-http")
                .put("listen","127.0.0.1").put("port",port).put("protocol","http").put("settings",settings));
        return root.toString();
    }

    synchronized void cancel() { if(activeCall!=null) activeCall.cancel(); }
    synchronized void close() {
        closed=true;
        cancel();
        client.connectionPool().evictAll();
        client.dispatcher().executorService().shutdown();
    }

    private synchronized void attach(Call call,BooleanSupplier cancelled) throws IOException {
        if(closed || cancelled.getAsBoolean()) throw new IOException("cancelled");
        if(activeCall!=null) throw new IOException("speed already running");
        activeCall=call;
    }
    private synchronized void detach(Call call) { if(activeCall==call) activeCall=null; }

    /** Short authenticated HTTPS verification on the existing instance.
     * No DNS/direct fallback in Java. A failure is not proof the core is dead. */
    Checks.Result quickVerify(BooleanSupplier cancelled) {
        return Checks.runHttp200(url->{
            if(cancelled.getAsBoolean()) throw new IOException("cancelled");
            Request request=new Request.Builder().url(url).header("Cache-Control","no-cache")
                    .header("Accept-Encoding","identity").header("Connection","close").build();
            Call call=client.newCall(request);
            call.timeout().timeout(3,TimeUnit.SECONDS);
            attach(call,cancelled);
            long start=System.nanoTime();
            try(Response response=call.execute()) {
                ResponseBody body=response.body();
                if(response.code()!=200 || body==null || body.byteStream().read()<0)
                    throw new IOException("invalid status or empty response");
                if(cancelled.getAsBoolean()) throw new IOException("cancelled");
                return Math.max(1,(System.nanoTime()-start)/1_000_000L);
            } finally { detach(call); }
        },cancelled);
    }

    static boolean validRange(int size,String range,long length,String encoding) {
        return length==size && (encoding==null || "identity".equalsIgnoreCase(encoding))
                && (("bytes 0-"+(size-1)+"/100000000").equals(range)
                || ("bytes 0-"+(size-1)+"/104857600").equals(range));
    }

    double download(int size,BooleanSupplier cancelled) throws Exception {
        if(size<=0 || size>TunTraffic.MANUAL_BYTES) throw new IllegalArgumentException("sample size");
        Request request=new Request.Builder().url(URL).header("Range","bytes=0-"+(size-1))
                .header("Accept-Encoding","identity").header("Cache-Control","no-cache")
                .header("Connection","close").build();
        Call call=client.newCall(request);
        attach(call,cancelled);
        try(Response response=call.execute()) {
            ResponseBody body=response.body();
            if(response.code()!=206 || body==null ||
                    !validRange(size,response.header("Content-Range"),body.contentLength(),response.header("Content-Encoding")))
                throw new IOException("speed endpoint range unsupported");
            long start=System.nanoTime();
            int total=0;
            byte[] buffer=new byte[8192];
            try(InputStream in=body.byteStream()) {
                while(total<size) {
                    if(cancelled.getAsBoolean()) throw new IOException("cancelled");
                    int n=in.read(buffer,0,Math.min(buffer.length,size-total));
                    if(n<0) throw new IOException("speed sample truncated");
                    total+=n;
                }
            }
            if(cancelled.getAsBoolean()) throw new IOException("cancelled");
            return TunTraffic.mbps(total,Math.max(1,(System.nanoTime()-start)/1_000_000L));
        } catch(java.io.InterruptedIOException timeout) {
            if(cancelled.getAsBoolean()) throw new IOException("cancelled",timeout);
            throw new SocketTimeoutException("speed timeout");
        } finally { detach(call); }
    }
}
