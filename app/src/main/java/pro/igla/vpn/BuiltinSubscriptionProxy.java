package pro.igla.vpn;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.TimeUnit;
import javax.net.SocketFactory;
import org.json.*;

/** Bootstrap subscriptions using trusted APK membership; no TUN or VPN consent. */
final class BuiltinSubscriptionProxy {
    private static final int MAX_ATTEMPTS=3;
    private static final class CleanupFailure extends IOException {CleanupFailure(){super("Автономное ядро не остановлено");}}

    static Subscription.Result fetch(IglaApp app,List<Profile> profiles,String address,Network preferred,
                                     Subscription.Cancellation cancellation)throws Exception {
        URL url=Subscription.validateUrl(address);
        ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
        Network network=preferred==null?cm.getActiveNetwork():preferred;
        guard(app,cm,network,cancellation);
        IOException failure=new IOException("Встроенные серверы: загрузка недоступна");
        int attempts=0;int limit=new SubscriptionConnection(app).retry()?MAX_ATTEMPTS:1;
        for(Profile profile:profiles){
            if(attempts>=limit)break;
            guard(app,cm,network,cancellation);
            if(profile.isAwg())continue;
            for(EngineManager.Candidate candidate:app.engines.candidates(profile,app.engines.dual()?EngineManager.AUTO:app.engines.mode())){
                if(attempts++>=limit)break;
                try{return attempt(app,cm,network,candidate,profile,address,url,cancellation);}
                catch(CleanupFailure fatal){throw fatal;}
                catch(IOException unavailable){guard(app,cm,network,cancellation);String m=unavailable.getMessage();if(m!=null&&(m.startsWith("HTTP ")||m.startsWith("Unsafe ")||m.toLowerCase(Locale.ROOT).contains("redirect")||m.equals("Subscription too large")))throw unavailable;failure.addSuppressed(unavailable);}
                catch(Exception|LinkageError unavailable){guard(app,cm,network,cancellation);failure.addSuppressed(new IOException("Автономное ядро недоступно"));}
            }
        }
        throw failure;
    }

    private static void guard(IglaApp app,ConnectivityManager cm,Network network,Subscription.Cancellation cancellation)throws IOException{
        if(cancellation!=null)cancellation.check();
        if(app.state!=IglaApp.State.IMPORTING||network==null||!network.equals(cm.getActiveNetwork())
                ||GatewaySharingService.blocksVpn(app))throw new IOException("Network changed");
        NetworkCapabilities caps=cm.getNetworkCapabilities(network);
        if(caps==null||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
            throw new IOException("Network changed");
        for(Network n:cm.getAllNetworks()){
            NetworkCapabilities c=cm.getNetworkCapabilities(n);
            if(c!=null&&c.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new IOException("VPN present");
        }
    }

    private static Subscription.Result attempt(IglaApp app,ConnectivityManager cm,Network network,
            EngineManager.Candidate candidate,Profile profile,String address,URL url,
            Subscription.Cancellation cancellation)throws Exception{
        int port;
        try(ServerSocket listener=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=listener.getLocalPort();}
        String user=UUID.randomUUID().toString(),pass=UUID.randomUUID().toString();
        boolean xray=candidate.engine.usesHostTun();
        String compiled=app.engines.compileVerified(candidate.engine,profile,false);
        JSONObject root=new JSONObject(xray?compiled:PreflightConfig.singBox(compiled));
        if(xray){
            JSONObject outbound=root.getJSONArray("outbounds").getJSONObject(0);
            if(!"proxy".equals(outbound.optString("tag")))throw new IOException("Proxy configuration unavailable");
            root.put("outbounds",new JSONArray().put(outbound));
            root.remove("routing");root.remove("dns");
            root.put("inbounds",new JSONArray().put(new JSONObject().put("tag","subscription-socks")
                .put("protocol","socks").put("listen","127.0.0.1").put("port",port)
                .put("settings",new JSONObject().put("auth","password").put("udp",false)
                    .put("accounts",new JSONArray().put(new JSONObject().put("user",user).put("pass",pass))))));
        }else{
            root.put("inbounds",new JSONArray().put(new JSONObject().put("type","socks")
                .put("tag","subscription-socks").put("listen","127.0.0.1").put("listen_port",port)
                .put("users",new JSONArray().put(new JSONObject().put("username",user).put("password",pass)))));
        }
        VpnEngine.Session session=candidate.engine.openSubscriptionProxy(app,network);
        okhttp3.OkHttpClient client=null;
        try{
            guard(app,cm,network,cancellation);
            session.startProxyScan(root.toString());
            if(!session.isRunning())throw new IOException("Proxy not running");
            InetSocketAddress local=new InetSocketAddress("127.0.0.1",port);
            SocketFactory factory=new SocketFactory(){
                @Override public Socket createSocket(){
                    return new Socket(Proxy.NO_PROXY){
                        @Override public void connect(SocketAddress target)throws IOException{connect(target,12000);}
                        @Override public void connect(SocketAddress target,int timeout)throws IOException{
                            try{
                                guard(app,cm,network,cancellation);
                                if(!(target instanceof InetSocketAddress))throw new IOException("Unsafe subscription address");
                                InetSocketAddress dest=(InetSocketAddress)target;
                                InetAddress ip=dest.getAddress();
                                if(ip==null||!Subscription.publicAddress(ip)||dest.getPort()!=443)
                                    throw new IOException("Unsafe subscription address");
                                super.connect(local,timeout==0?12000:Math.min(timeout,12000));
                                int old=getSoTimeout();setSoTimeout(12000);
                                try{
                                    DataInputStream in=new DataInputStream(getInputStream());
                                    DataOutputStream out=new DataOutputStream(getOutputStream());
                                    out.write(new byte[]{5,1,2});out.flush();
                                    if(in.readUnsignedByte()!=5||in.readUnsignedByte()!=2)throw new IOException("Proxy authentication unavailable");
                                    byte[] u=user.getBytes(StandardCharsets.US_ASCII),p=pass.getBytes(StandardCharsets.US_ASCII);
                                    out.writeByte(1);out.writeByte(u.length);out.write(u);out.writeByte(p.length);out.write(p);out.flush();
                                    if(in.readUnsignedByte()!=1||in.readUnsignedByte()!=0)throw new IOException("Proxy authentication failed");
                                    byte[] bytes=ip.getAddress();
                                    out.write(new byte[]{5,1,0,(byte)(bytes.length==4?1:4)});
                                    out.write(bytes);out.writeShort(443);out.flush();
                                    if(in.readUnsignedByte()!=5||in.readUnsignedByte()!=0||in.readUnsignedByte()!=0)throw new IOException("Proxy CONNECT failed");
                                    int type=in.readUnsignedByte(),len;
                                    if(type==1)len=4;else if(type==4)len=16;else if(type==3)len=in.readUnsignedByte();else throw new IOException("Invalid proxy reply");
                                    in.readFully(new byte[len+2]);
                                }finally{setSoTimeout(old);}
                                guard(app,cm,network,cancellation);
                            }catch(IOException|RuntimeException e){try{close();}catch(IOException ignored){}throw e;}
                        }
                    };
                }
                @Override public Socket createSocket(String h,int p)throws IOException{throw new IOException("Resolved route required");}
                @Override public Socket createSocket(String h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Resolved route required");}
                @Override public Socket createSocket(InetAddress h,int p)throws IOException{throw new IOException("Resolved route required");}
                @Override public Socket createSocket(InetAddress h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Resolved route required");}
            };
            okhttp3.Dns resolver=new SubscriptionDns(new SettingsRepository(app).subscriptionDns(),network);
            client=new okhttp3.OkHttpClient.Builder().socketFactory(factory).proxy(Proxy.NO_PROXY)
                .dns(h->Subscription.checkedAddresses(h,resolver))
                .cookieJar(okhttp3.CookieJar.NO_COOKIES).followRedirects(false).followSslRedirects(false)
                .retryOnConnectionFailure(false).connectTimeout(12,TimeUnit.SECONDS).readTimeout(12,TimeUnit.SECONDS)
                .callTimeout(25,TimeUnit.SECONDS).build();
            Subscription.Result result=Subscription.fetchWithClient(address,url,client,cancellation);
            guard(app,cm,network,cancellation);
            return result;
        }finally{
            if(client!=null){client.connectionPool().evictAll();client.dispatcher().executorService().shutdown();}
            try{session.dispose();if(session.isRunning())throw new CleanupFailure();}
            catch(Exception|LinkageError cleanup){throw new CleanupFailure();}
        }
    }
    private BuiltinSubscriptionProxy(){}
}
