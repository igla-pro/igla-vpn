package pro.igla.vpn;

import android.content.Context;
import android.net.Network;
import java.io.IOException;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.*;
import java.util.Arrays;
import java.util.Collections;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import javax.net.SocketFactory;

/** Ordinary HTTPS through a dedicated, short-lived, network-bound ByeDPI SOCKS hop. */
final class SubscriptionByeDpi {
    static final String PRESET="subscription_preset_v1";
    private SubscriptionByeDpi(){}
    static Subscription.Result fetchNative(Context context,String address,String doh,SubscriptionFronting front,Network preferred,Subscription.Cancellation cancellation)throws IOException{
        URL url=Subscription.validateUrl(address);
        if(!ByeDpiScanner.available(context))throw new IOException("ByeDPI подписок: библиотека отсутствует");
        if(cancellation!=null)cancellation.check();
        ByeDpiScanner hop=new ByeDpiScanner(context);
        try{
            Network network=hop.subscriptionNetwork(preferred);
            // The TLS front name, rather than the inner HTTP authority, is the
            // configured strategy's reference host in fronting mode.
            String host=front==null?url.getHost().toLowerCase(Locale.ROOT):front.sni;
            android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(context);
            String selected=ProfileCatalog.preset(context,ProfileCatalog.Use.SUBSCRIPTIONS);
            ByeDpiScanner.Strategy strategy=selected.isEmpty()?
                ByeDpiCatalog.verified(prefs,ScanNetwork.current(context),Collections.singletonList(host)):
                ByeDpiPresets.resolve(ByeDpiPresets.selected(selected),host);
            if(strategy==null)throw new IOException("ByeDPI подписок: выберите пресет или проверьте домен");
            int port=hop.openSubscriptionHop(strategy,network);
            if(cancellation!=null)cancellation.check();
            return SubscriptionEch.fetchViaByeDpi(address,doh,front,network,cancellation,port,hop);
        }finally{hop.closeHop();}
    }
    static Subscription.Result fetch(Context context,String address,Network preferred,Subscription.Cancellation cancellation)throws IOException{
        URL url=Subscription.validateUrl(address);
        if(!ByeDpiScanner.available(context))throw new IOException("ByeDPI подписок: библиотека отсутствует");
        if(cancellation!=null)cancellation.check();
        ByeDpiScanner hop=new ByeDpiScanner(context);
        okhttp3.OkHttpClient client=null;
        try{
            Network network=hop.subscriptionNetwork(preferred);
            String host=url.getHost().toLowerCase(Locale.ROOT);
            android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(context);
            String selected=ProfileCatalog.preset(context,ProfileCatalog.Use.SUBSCRIPTIONS);
            ByeDpiScanner.Strategy strategy=selected.isEmpty()?
                ByeDpiCatalog.verified(prefs,ScanNetwork.current(context),Collections.singletonList(host)):
                ByeDpiPresets.resolve(ByeDpiPresets.selected(selected),host);
            if(strategy==null)throw new IOException("ByeDPI подписок: выберите пресет или проверьте домен");
            int port=hop.openSubscriptionHop(strategy,network);
            if(cancellation!=null)cancellation.check();
            final InetSocketAddress listener=new InetSocketAddress("127.0.0.1",port);
            // OkHttp resolves and validates the origin BEFORE connecting its raw socket.
            // The raw socket always connects through the local SOCKS hop, using that
            // resolved public IP. Never use OkHttp's SOCKS route (remote DNS).
            SocketFactory sockets=new SocketFactory(){
                @Override public Socket createSocket()throws IOException{
                    hop.requireUnderlyingNetwork(network);
                    return new Socket(Proxy.NO_PROXY){
                        @Override public void connect(SocketAddress target)throws IOException{connect(target,15000);}
                        @Override public void connect(SocketAddress target,int timeout)throws IOException{
                            try{
                                if(!(target instanceof InetSocketAddress))throw new IOException("Unsafe subscription address");
                                InetSocketAddress destination=(InetSocketAddress)target;
                                InetAddress ip=destination.getAddress();
                                if(ip==null||!Subscription.publicAddress(ip)||destination.getPort()!=443)
                                    throw new IOException("Unsafe subscription address");
                                hop.requireUnderlyingNetwork(network);
                                // Never give the SOCKS server a hostname to re-resolve.
                                super.connect(listener,timeout);
                                int previousTimeout=getSoTimeout();
                                setSoTimeout(previousTimeout==0?15000:Math.min(previousTimeout,15000));
                                try{
                                    DataInputStream in=new DataInputStream(getInputStream());
                                    DataOutputStream out=new DataOutputStream(getOutputStream());
                                    out.write(new byte[]{5,1,0});out.flush();
                                    if(in.readUnsignedByte()!=5||in.readUnsignedByte()!=0)throw new IOException("ByeDPI SOCKS greeting failed");
                                    byte[] bytes=ip.getAddress();
                                    out.write(new byte[]{5,1,0,(byte)(bytes.length==4?1:4)});out.write(bytes);out.writeShort(443);out.flush();
                                    if(in.readUnsignedByte()!=5||in.readUnsignedByte()!=0||in.readUnsignedByte()!=0)
                                        throw new IOException("ByeDPI SOCKS CONNECT failed");
                                    int type=in.readUnsignedByte(),length;
                                    if(type==1)length=4;else if(type==4)length=16;else if(type==3)length=in.readUnsignedByte();else throw new IOException("Invalid SOCKS reply");
                                    in.readFully(new byte[length+2]);
                                }finally{setSoTimeout(previousTimeout);}
                                hop.requireUnderlyingNetwork(network);
                            }catch(IOException|RuntimeException failure){try{close();}catch(IOException ignored){}throw failure;}
                        }
                    };
                }
                @Override public Socket createSocket(String h,int p)throws IOException{throw new IOException("Resolved route required");}
                @Override public Socket createSocket(String h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Resolved route required");}
                @Override public Socket createSocket(InetAddress h,int p)throws IOException{throw new IOException("Resolved route required");}
                @Override public Socket createSocket(InetAddress h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Resolved route required");}
            };
            client=new okhttp3.OkHttpClient.Builder()
                .dns(h->{try{hop.requireUnderlyingNetwork(network);}catch(IOException invalid){UnknownHostException e=new UnknownHostException("Network changed");e.initCause(invalid);throw e;}
                    return Subscription.checkedAddresses(h,name->new SubscriptionDns(new SettingsRepository(context).subscriptionDns(),network).lookup(name));})
                .socketFactory(sockets).proxy(Proxy.NO_PROXY).cookieJar(okhttp3.CookieJar.NO_COOKIES)
                .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
                .connectTimeout(15,TimeUnit.SECONDS).readTimeout(15,TimeUnit.SECONDS).callTimeout(90,TimeUnit.SECONDS).build();
            Subscription.Result result=Subscription.fetchWithClient(address,url,client,cancellation);
            hop.requireUnderlyingNetwork(network);
            if(cancellation!=null)cancellation.check();
            return result;
        }finally{
            if(client!=null){client.connectionPool().evictAll();client.dispatcher().executorService().shutdown();}
            hop.closeHop();
        }
    }
}
