package pro.igla.vpn;

import android.net.Network;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.TimeUnit;
import okhttp3.*;

/** Explicit direct-network consent; DNS and sockets are bound to the same Network. */
final class GeoUpdateTransport implements Closeable {
 private final OkHttpClient client;
 private final Subscription.Cancellation cancel;
 private final long deadline=System.nanoTime()+TimeUnit.MINUTES.toNanos(7);
 GeoUpdateTransport(Network network,Subscription.Cancellation cancel){
  this.cancel=cancel;
  client=new OkHttpClient.Builder().dns(host->Subscription.checkedAddresses(host,h->Arrays.asList(network.getAllByName(h))))
   .socketFactory(network.getSocketFactory()).proxy(Proxy.NO_PROXY).cookieJar(CookieJar.NO_COOKIES)
   .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
   .connectTimeout(15,TimeUnit.SECONDS).readTimeout(20,TimeUnit.SECONDS).build();
 }
 GeoCatalog catalog()throws IOException{
  ByteArrayOutputStream out=new ByteArrayOutputStream();
  download(new URL(GeoCatalog.URL),true,GeoCatalog.MAX_BYTES,out);
  return GeoCatalog.parse(new String(out.toByteArray(),StandardCharsets.UTF_8));
 }
 void asset(GeoCatalog.Asset asset,File dest)throws IOException{
  try(FileOutputStream out=new FileOutputStream(dest)){
   download(new URL(asset.url),false,GeoStore.LIMIT,out);out.getFD().sync();
  }
 }
 private void download(URL url,boolean catalog,long limit,OutputStream out)throws IOException{
  for(int redirects=0;redirects<5;redirects++){
   cancel.check();
   long left=deadline-System.nanoTime();
   if(left<=0)throw new SocketTimeoutException();
   if(!GeoCatalog.transportAllowed(url,catalog))throw new IOException("Geo download host rejected");
   Call call=client.newCall(new Request.Builder().url(url).header("Accept-Encoding","identity").header("User-Agent","igLA-VPN/0.9.4.4").build());
   call.timeout().timeout(Math.min(left,TimeUnit.MINUTES.toNanos(3)),TimeUnit.NANOSECONDS);
   cancel.attach(call);
   try(Response r=call.execute()){
    if(r.code()>=300&&r.code()<400){
     String location=r.header("Location");
     if(catalog||location==null)throw new IOException("Geo catalog redirect rejected");
     url=new URL(url,location);continue;
    }
    ResponseBody body=r.body();
    if(r.code()!=200||body==null||body.contentLength()>limit)throw new IOException("Geo download failed");
    try(InputStream in=body.byteStream()){
     byte[] bytes=new byte[32768];long size=0;
     for(int n;(n=in.read(bytes))!=-1;){
      cancel.check();size+=n;if(size>limit||System.nanoTime()>=deadline)throw new IOException("Geo download limit");
      out.write(bytes,0,n);
     }
     if(size==0)throw new IOException("Empty geo asset");
    }
    return;
   }finally{cancel.detach(call);}
  }
  throw new IOException("Geo redirects exceeded");
 }
 @Override public void close(){client.connectionPool().evictAll();client.dispatcher().executorService().shutdown();}
}
