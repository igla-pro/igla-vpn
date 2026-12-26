package pro.igla.vpn;

import android.net.Network;
import java.io.*;
import java.net.*;
import java.util.concurrent.TimeUnit;
import javax.net.SocketFactory;

/** Reuse the authenticated proxy-only inlet of the verified live core. */
final class ActiveSubscriptionProxy {
    final ShareUpstream inlet;
    final Network ordinary;
    ActiveSubscriptionProxy(ShareUpstream inlet,Network ordinary){this.inlet=inlet;this.ordinary=ordinary;}
    private void guard(IglaApp app,Subscription.Cancellation cancel)throws IOException{
        if(cancel!=null)cancel.check();
        if(app.subscriptionUpstream!=this||app.state!=IglaApp.State.ACTIVE||app.systemLockdown||ordinary==null)
            throw new IOException("Активный VPN недоступен");
        android.net.ConnectivityManager cm=app.getSystemService(android.net.ConnectivityManager.class);
        android.net.NetworkCapabilities caps=cm==null?null:cm.getNetworkCapabilities(ordinary);
        if(caps==null||!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
            throw new IOException("Network changed");
    }
    Subscription.Result fetch(IglaApp app,String address,SettingsRepository settings,Subscription.Cancellation cancel)throws IOException{
        guard(app,cancel);
        URL url=Subscription.validateUrl(address);
        SocketFactory factory=new SocketFactory(){
            @Override public Socket createSocket(){
                return new Socket(Proxy.NO_PROXY){
                    @Override public void connect(SocketAddress target)throws IOException{connect(target,12000);}
                    @Override public void connect(SocketAddress target,int timeout)throws IOException{
                        try{
                            guard(app,cancel);
                            if(!(target instanceof InetSocketAddress))throw new IOException("Unsafe subscription address");
                            InetSocketAddress dest=(InetSocketAddress)target;
                            InetAddress ip=dest.getAddress();
                            if(ip==null||!Subscription.publicAddress(ip)||dest.getPort()!=443)throw new IOException("Unsafe subscription address");
                            String host=ip.getHostAddress();
                            String authority=(ip instanceof Inet6Address?"["+host+"]":host)+":443";
                            super.connect(new InetSocketAddress("127.0.0.1",inlet.port),timeout==0?12000:Math.min(timeout,12000));
                            int old=getSoTimeout();setSoTimeout(12000);
                            try{
                                ShareProtocol.write(getOutputStream(),"CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\nProxy-Authorization: Basic "+ShareProtocol.basic(inlet.user,inlet.password)+"\r\n\r\n");
                                String response=ShareProtocol.header(getInputStream()).split("\r\n",2)[0];
                                if(!response.matches("HTTP/1\\.[01] 200(?: .*)?"))throw new IOException("Private proxy rejected");
                            }finally{setSoTimeout(old);}
                            guard(app,cancel);
                        }catch(IOException|RuntimeException e){try{close();}catch(IOException ignored){}throw e;}
                    }
                };
            }
            @Override public Socket createSocket(String h,int p)throws IOException{throw new IOException("Resolved route required");}
            @Override public Socket createSocket(String h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Resolved route required");}
            @Override public Socket createSocket(InetAddress h,int p)throws IOException{throw new IOException("Resolved route required");}
            @Override public Socket createSocket(InetAddress h,int p,InetAddress l,int lp)throws IOException{throw new IOException("Resolved route required");}
        };
        okhttp3.Dns resolver=new SubscriptionDns(settings.subscriptionDns(),ordinary);
        okhttp3.OkHttpClient client=new okhttp3.OkHttpClient.Builder().socketFactory(factory).proxy(Proxy.NO_PROXY)
            .dns(h->Subscription.checkedAddresses(h,resolver)).cookieJar(okhttp3.CookieJar.NO_COOKIES)
            .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
            .connectTimeout(12,TimeUnit.SECONDS).readTimeout(12,TimeUnit.SECONDS).callTimeout(25,TimeUnit.SECONDS).build();
        try{Subscription.Result result=Subscription.fetchWithClient(address,url,client,cancel);guard(app,cancel);return result;}
        finally{client.connectionPool().evictAll();client.dispatcher().executorService().shutdown();}
    }
}
