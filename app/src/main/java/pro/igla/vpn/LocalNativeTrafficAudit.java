package pro.igla.vpn;

import android.content.Context;
import java.io.*;
import java.net.*;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;
import static pro.igla.vpn.NativeCapabilityAudit.*;

/** Real payloads through two loopback protocol endpoints in the bundled core.
 * Never opens a TUN, reads profiles or connects to external endpoints. */
final class LocalNativeTrafficAudit {
    private static final String USER="qa", PASS="fixture-only";
    private static final InetAddress LOOP;
    static { try { LOOP=InetAddress.getByName("127.0.0.1"); } catch(Exception e){throw new AssertionError(e);} }
    private static final int TIMEOUT=5000;
    private static boolean singInitialized,xrayInitialized;
    static void run(Context ctx,boolean xray) {
        String engine=xray?"Xray":"sing-box";
        for(String variant:new String[]{"vless","vless_fast_open","vless_keepalive","vless_mptcp","vless_socket_options","vmess","shadowsocks","trojan","socks","http"}){
            checkpoint();
            String label=engine+" LOCAL_TRAFFIC "+variant;
            log(label+" START");
            try { exercise(ctx,xray,variant,label); }
            catch(java.util.concurrent.CancellationException e){throw e;}
            catch(Throwable e){log(label+" FAIL "+describe(e));}
        }
        log(engine+" REMOTE_NOT_RUN (requires selected user-controlled server; no external traffic)");
    }
    private static JSONObject obj(Object... a)throws JSONException{
        JSONObject j=new JSONObject(); for(int i=0;i<a.length;i+=2)j.put((String)a[i],a[i+1]);return j;
    }
    private static JSONArray arr(Object... a){JSONArray j=new JSONArray();for(Object v:a)j.put(v);return j;}
    private static int port()throws IOException{try(ServerSocket s=new ServerSocket(0,1,LOOP)){return s.getLocalPort();}}
    static JSONObject config(boolean xray,String variant,int ingress,int peer,String uuid)throws JSONException{
        String proto=variant.startsWith("vless")?"vless":variant;
        if(xray){
            JSONObject inbound=obj("tag","entry","listen","127.0.0.1","port",ingress,"protocol","socks",
                "settings",obj("auth","password","accounts",arr(obj("user",USER,"pass",PASS)),"udp",true));
            JSONObject server=obj("tag","peer","listen","127.0.0.1","port",peer,"protocol",proto);
            JSONObject client=obj("tag","proxy","protocol",proto);
            switch(proto){
                case "vless":server.put("settings",obj("clients",arr(obj("id",uuid)),"decryption","none"));
                    client.put("settings",obj("address","127.0.0.1","port",peer,"id",uuid,"encryption","none"));break;
                case "vmess":server.put("settings",obj("clients",arr(obj("id",uuid,"alterId",0))));
                    client.put("settings",obj("vnext",arr(obj("address","127.0.0.1","port",peer,"users",arr(obj("id",uuid,"security","auto","alterId",0))))));break;
                case "shadowsocks":server.put("settings",obj("method","aes-128-gcm","password",PASS,"network","tcp,udp"));
                    client.put("settings",obj("servers",arr(obj("address","127.0.0.1","port",peer,"method","aes-128-gcm","password",PASS))));break;
                case "trojan":server.put("settings",obj("clients",arr(obj("password",PASS))));
                    client.put("settings",obj("servers",arr(obj("address","127.0.0.1","port",peer,"password",PASS))));break;
                case "socks":case "http":
                    server.put("settings",obj("auth","password","accounts",arr(obj("user",USER,"pass",PASS)),"udp",true));
                    client.put("settings",obj("servers",arr(obj("address","127.0.0.1","port",peer,"users",arr(obj("user",USER,"pass",PASS))))));break;
                default:throw new JSONException("unknown fixture");
            }
            if(variant.startsWith("vless_")){
                JSONObject opts=obj();
                if(variant.endsWith("fast_open")||variant.endsWith("socket_options"))opts.put("tcpFastOpen",true);
                if(variant.endsWith("keepalive")||variant.endsWith("socket_options"))opts.put("tcpKeepAliveIdle",60).put("tcpKeepAliveInterval",30);
                if(variant.endsWith("mptcp")||variant.endsWith("socket_options"))opts.put("tcpMptcp",true);
                client.put("streamSettings",obj("network","raw","sockopt",opts));
            }
            return obj("log",obj("loglevel","error"),"inbounds",arr(inbound,server),"outbounds",arr(client,obj("tag","direct","protocol","freedom")),
                "routing",obj("rules",arr(obj("type","field","inboundTag",arr("peer"),"outboundTag","direct"),
                obj("type","field","inboundTag",arr("entry"),"outboundTag","proxy"))));
        }
        JSONObject inbound=obj("tag","entry","type","socks","listen","127.0.0.1","listen_port",ingress,"users",arr(obj("username",USER,"password",PASS)));
        JSONObject server=obj("tag","peer","type",proto,"listen","127.0.0.1","listen_port",peer);
        JSONObject client=obj("tag","proxy","type",proto,"server","127.0.0.1","server_port",peer);
        switch(proto){
            case "vless":case "vmess":
                server.put("users",arr(obj("uuid",uuid)));client.put("uuid",uuid);
                if(proto.equals("vmess"))client.put("security","auto");break;
            case "shadowsocks":
                server.put("method","aes-128-gcm").put("password",PASS);client.put("method","aes-128-gcm").put("password",PASS);break;
            case "trojan":server.put("users",arr(obj("password",PASS)));client.put("password",PASS);break;
            case "socks":case "http":server.put("users",arr(obj("username",USER,"password",PASS)));client.put("username",USER).put("password",PASS);break;
            default:throw new JSONException("unknown fixture");
        }
        if(variant.startsWith("vless_")){
            if(variant.endsWith("fast_open")||variant.endsWith("socket_options"))client.put("tcp_fast_open",true);
            if(variant.endsWith("keepalive")||variant.endsWith("socket_options"))client.put("tcp_keep_alive","60s").put("tcp_keep_alive_interval","30s");
            if(variant.endsWith("mptcp")||variant.endsWith("socket_options"))client.put("tcp_multi_path",true);
        }
        return obj("log",obj("level","error"),"inbounds",arr(inbound,server),"outbounds",arr(client,obj("tag","direct","type","direct")),
            "route",obj("rules",arr(obj("inbound",arr("peer"),"action","route","outbound","direct"),
            obj("inbound",arr("entry"),"action","route","outbound","proxy")),"final","proxy"));
    }
    static void exercise(Context ctx,boolean xray,String variant,String label)throws Exception{
        int ingress=port(), peer=port();while(peer==ingress)peer=port();
        String uuid=UUID.randomUUID().toString();
        String token=UUID.randomUUID().toString();
        // Start with no direct path: the only client socket is the authenticated SOCKS ingress.
        try(ServerSocket echo=new ServerSocket(0,4,LOOP);DatagramSocket udp=new DatagramSocket(0,LOOP)){
            echo.setSoTimeout(TIMEOUT);udp.setSoTimeout(TIMEOUT);
            JSONObject root=config(xray,variant,ingress,peer,uuid);
            try(AutoCloseable running=start(ctx,xray,root.toString())){
                checkpoint();
                try(Socket bad=connect(ingress)){
                    if(auth(bad,"wrong"))throw new IOException("invalid credentials accepted");
                }
                log(label+" AUTH_NEGATIVE_PASS");
                java.util.concurrent.FutureTask<Boolean> response=new java.util.concurrent.FutureTask<>(()->{
                    try(Socket remote=echo.accept()){
                        remote.setSoTimeout(TIMEOUT);
                        BufferedReader in=new BufferedReader(new InputStreamReader(remote.getInputStream(),StandardCharsets.US_ASCII));
                        if(!("GET /"+token+" HTTP/1.1").equals(in.readLine()))return false;
                        byte[] body=token.getBytes(StandardCharsets.US_ASCII);
                        remote.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Length: "+body.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                        remote.getOutputStream().write(body);remote.getOutputStream().flush();return true;
                    }
                });
                Thread t=new Thread(response,"qa-http-echo");t.setDaemon(true);t.start();
                try(Socket client=connect(ingress)){
                    if(!auth(client,PASS))throw new IOException("valid credentials rejected");
                    request(client,1,echo.getLocalPort());
                    client.getOutputStream().write(("GET /"+token+" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    BufferedReader in=new BufferedReader(new InputStreamReader(client.getInputStream(),StandardCharsets.US_ASCII));
                    if(!"HTTP/1.1 200 OK".equals(in.readLine()))throw new IOException("HTTP status");
                    String line;while((line=in.readLine())!=null&&!line.isEmpty()){}
                    char[] data=new char[token.length()];int n=0;
                    while(n<data.length){int k=in.read(data,n,data.length-n);if(k<0)break;n+=k;}
                    if(!token.equals(new String(data,0,n))||!response.get(6,java.util.concurrent.TimeUnit.SECONDS))throw new IOException("payload mismatch");
                }
                log(label+" TCP_HTTP_PAYLOAD_PASS"+(variant.startsWith("vless_")?" CONFIGURED_OPTIONS_EFFECT_UNKNOWN":""));
                checkpoint();
                if(variant.equals("http"))log(label+" UDP_NOT_APPLICABLE");
                else try{udp(ingress,udp,token);log(label+" UDP_PAYLOAD_PASS");}
                catch(Exception e){log(label+" UDP_FAIL "+describe(e));}
            }
        }
    }
    private static Socket connect(int port)throws IOException{
        Socket s=new Socket();try{s.connect(new InetSocketAddress(LOOP,port),TIMEOUT);s.setSoTimeout(TIMEOUT);return s;}catch(IOException e){s.close();throw e;}
    }
    private static boolean auth(Socket s,String password)throws IOException{
        DataInputStream in=new DataInputStream(s.getInputStream());OutputStream out=s.getOutputStream();
        out.write(new byte[]{5,1,2});if(in.readUnsignedByte()!=5||in.readUnsignedByte()!=2)throw new IOException("SOCKS auth method");
        byte[] u=USER.getBytes(StandardCharsets.US_ASCII),p=password.getBytes(StandardCharsets.US_ASCII);
        out.write(1);out.write(u.length);out.write(u);out.write(p.length);out.write(p);
        return in.readUnsignedByte()==1&&in.readUnsignedByte()==0;
    }
    private static InetSocketAddress request(Socket s,int cmd,int port)throws IOException{
        DataInputStream in=new DataInputStream(s.getInputStream());s.getOutputStream().write(new byte[]{5,(byte)cmd,0,1,127,0,0,1,(byte)(port>>8),(byte)port});
        if(in.readUnsignedByte()!=5||in.readUnsignedByte()!=0)throw new IOException("SOCKS request rejected");
        in.readUnsignedByte();int type=in.readUnsignedByte();byte[] addr;
        if(type==1)addr=new byte[4];else if(type==4)addr=new byte[16];else if(type==3)addr=new byte[in.readUnsignedByte()];else throw new IOException("SOCKS address type");
        in.readFully(addr);int p=in.readUnsignedShort();
        InetAddress a=type==3?InetAddress.getByName(new String(addr,StandardCharsets.US_ASCII)):InetAddress.getByAddress(addr);
        if(a.isAnyLocalAddress())a=LOOP;if(!a.isLoopbackAddress())throw new IOException("non-local relay");
        return new InetSocketAddress(a,p);
    }
    private static void udp(int ingress,DatagramSocket echo,String token)throws Exception{
        byte[] data=token.getBytes(StandardCharsets.US_ASCII);
        java.util.concurrent.FutureTask<Boolean> task=new java.util.concurrent.FutureTask<>(()->{
            DatagramPacket packet=new DatagramPacket(new byte[256],256);echo.receive(packet);
            if(!Arrays.equals(data,Arrays.copyOf(packet.getData(),packet.getLength())))return false;
            echo.send(packet);return true;
        });
        Thread t=new Thread(task,"qa-udp-echo");t.setDaemon(true);t.start();
        try(Socket control=connect(ingress);DatagramSocket client=new DatagramSocket(0,LOOP)){
            if(!auth(control,PASS))throw new IOException("UDP auth rejected");
            InetSocketAddress relay=request(control,3,client.getLocalPort());client.setSoTimeout(TIMEOUT);
            int port=echo.getLocalPort();
            ByteArrayOutputStream packet=new ByteArrayOutputStream();packet.write(new byte[]{0,0,0,1,127,0,0,1,(byte)(port>>8),(byte)port});packet.write(data);
            byte[] wire=packet.toByteArray();client.send(new DatagramPacket(wire,wire.length,relay));
            DatagramPacket reply=new DatagramPacket(new byte[256],256);client.receive(reply);
            byte[] raw=reply.getData();
            if(!relay.equals(reply.getSocketAddress())||reply.getLength()!=10+data.length||raw[0]!=0||raw[1]!=0||raw[2]!=0||raw[3]!=1||
                !Arrays.equals(data,Arrays.copyOfRange(raw,10,reply.getLength()))||!task.get(6,java.util.concurrent.TimeUnit.SECONDS))throw new IOException("UDP payload mismatch");
        }
    }
    private static Object defaults(Class<?> type){
        if(type==boolean.class)return false;if(type==int.class)return 0;if(type==long.class)return 0L;
        if(type==String.class)return "";
        return null;
    }
    private static Object proxy(Class<?> type,java.lang.reflect.InvocationHandler handler){
        return java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},handler);
    }
    private static AutoCloseable start(Context ctx,boolean xray,String config)throws Exception{
        Class.forName("go.Seq").getMethod("setContext",Context.class).invoke(null,ctx.getApplicationContext());
        if(xray){
            Class<?> lib=Class.forName("io.nekohasekai.libv2ray.Libv2ray"),cb=Class.forName("io.nekohasekai.libv2ray.CoreCallbackHandler");
            if(!xrayInitialized){lib.getMethod("initCoreEnv",String.class,String.class).invoke(null,ctx.getFilesDir().getAbsolutePath(),"");xrayInitialized=true;}
            Object callback=proxy(cb,(p,m,a)->defaults(m.getReturnType()));
            Object controller=lib.getMethod("newCoreController",cb).invoke(null,callback);
            Method start=null;for(Method m:controller.getClass().getMethods())if(m.getName().equals("startLoop")&&m.getParameterCount()==2)start=m;
            Method stop=controller.getClass().getMethod("stopLoop");
            try{if(start==null)throw new IOException("start API absent");start.invoke(controller,config,-1);
                if(!Boolean.TRUE.equals(controller.getClass().getMethod("getIsRunning").invoke(controller)))throw new IOException("not running");}
            catch(Exception e){try{stop.invoke(controller);}catch(Exception cleanup){e.addSuppressed(cleanup);}throw e;}
            return ()->stop.invoke(controller);
        }
        Class<?> lib=Class.forName("io.nekohasekai.libbox.Libbox"),handler=Class.forName("io.nekohasekai.libbox.CommandServerHandler"),
            platform=Class.forName("io.nekohasekai.libbox.PlatformInterface"),options=Class.forName("io.nekohasekai.libbox.SetupOptions"),
            overrides=Class.forName("io.nekohasekai.libbox.OverrideOptions");
        if(!singInitialized){
            File dir=new File(ctx.getCacheDir(),"isolated-native-traffic-qa");if(!dir.isDirectory()&&!dir.mkdirs())throw new IOException("QA directory");
            Object setup=options.getConstructor().newInstance();
            for(String name:new String[]{"setBasePath","setWorkingPath","setTempPath"})options.getMethod(name,String.class).invoke(setup,dir.getAbsolutePath());
            options.getMethod("setFixAndroidStack",boolean.class).invoke(setup,true);
            lib.getMethod("setup",options).invoke(null,setup);singInitialized=true;
        }
        Object h=proxy(handler,(p,m,a)->defaults(m.getReturnType()));
        Object pl=proxy(platform,(p,m,a)->{
            if(m.getName().equals("openTun"))throw new IllegalStateException("TUN forbidden in local audit");
            if(m.getName().equals("getInterfaces"))return proxy(m.getReturnType(),(q,n,b)->defaults(n.getReturnType()));
            return defaults(m.getReturnType());
        });
        lib.getMethod("checkConfig",String.class).invoke(null,config);
        Object server=lib.getMethod("newCommandServer",handler,platform).invoke(null,h,pl);
        Method close=server.getClass().getMethod("close"),closeService=server.getClass().getMethod("closeService");
        AutoCloseable cleanup=()->{try{closeService.invoke(server);}finally{close.invoke(server);}};
        try{server.getClass().getMethod("start").invoke(server);
            server.getClass().getMethod("startOrReloadService",String.class,overrides).invoke(server,config,overrides.getConstructor().newInstance());}
        catch(Exception e){try{cleanup.close();}catch(Exception c){e.addSuppressed(c);}throw e;}
        return cleanup;
    }
}
