package pro.igla.vpn;

import android.net.Network;
import android.os.ParcelFileDescriptor;
import java.io.IOException;
import java.lang.reflect.*;
import java.util.*;
import org.json.*;

/** Standalone HTTPS transports in the shared Go AAR, independent of VPN services. */
final class SubscriptionEch {
    private SubscriptionEch(){}
    static Subscription.Result fetch(String address,String doh,Network network,Subscription.Cancellation cancellation)throws IOException{
        return fetchNative(address,doh,null,network,cancellation,0,null,false,false,false);
    }
    static Subscription.Result fetchFronted(String address,String doh,SubscriptionFronting front,Network network,Subscription.Cancellation cancellation)throws IOException{
        if(!front.host.equalsIgnoreCase(Subscription.validateUrl(address).getHost()))
            throw new IOException("Domain Fronting: домен подписки не совпадает с Host");
        return fetchNative(address,doh,front,network,cancellation,0,null,false,false,false);
    }
    static Subscription.Result fetchViaByeDpi(String address,String doh,SubscriptionFronting front,Network network,Subscription.Cancellation cancellation,int port,ByeDpiScanner hop)throws IOException{
        if(port<1||port>65535||hop==null)throw new IOException("ByeDPI: нет локального SOCKS");
        if(front!=null&&!front.host.equalsIgnoreCase(Subscription.validateUrl(address).getHost()))
            throw new IOException("Domain Fronting: домен подписки не совпадает с Host");
        return fetchNative(address,doh,front,network,cancellation,port,hop,false,false,false);
    }
    static Subscription.Result fetchHttp3(String address,String doh,Network network,Subscription.Cancellation cancellation)throws IOException{
        return fetchNative(address,doh,null,network,cancellation,0,null,true,false,false);
    }
    static Subscription.Result fetchEchFragmented(String address,String doh,Network network,Subscription.Cancellation cancellation)throws IOException{
        return fetchNative(address,doh,null,network,cancellation,0,null,false,true,false);
    }
    static Subscription.Result fetchHttp3Ech(String address,String doh,Network network,Subscription.Cancellation cancellation)throws IOException{
        return fetchNative(address,doh,null,network,cancellation,0,null,true,false,true);
    }
    private static Subscription.Result fetchNative(String address,String doh,SubscriptionFronting front,Network network,Subscription.Cancellation cancellation,int socksPort,ByeDpiScanner hop,boolean http3,boolean fragment,boolean h3ech)throws IOException{
        return Subscription.fetchBoth(address,cancellation,compatibility->fetchNativeIdentity(address,doh,front,network,cancellation,socksPort,hop,http3,fragment,h3ech,compatibility));
    }
    private static Subscription.Result fetchNativeIdentity(String address,String doh,SubscriptionFronting front,Network network,Subscription.Cancellation cancellation,int socksPort,ByeDpiScanner hop,boolean http3,boolean fragment,boolean h3ech,boolean compatibility)throws IOException{
        Subscription.validateUrl(address);
        if(cancellation!=null)cancellation.check();
        String mode=http3?"HTTP/3":front==null?"ECH":"Domain Fronting";
        try{
            Class<?> api=Class.forName("io.nekohasekai.libv2ray.Libv2ray");
            Class<?> binding=Class.forName("io.nekohasekai.libv2ray.SubscriptionNetwork");
            Object callback=Proxy.newProxyInstance(binding.getClassLoader(),new Class<?>[]{binding},(proxy,method,args)->{
                switch(method.getName()){
                    case "bind":
                        if(network==null)return true;
                        try(ParcelFileDescriptor fd=ParcelFileDescriptor.fromFd(((Number)args[0]).intValue())){
                            network.bindSocket(fd.getFileDescriptor());return true;
                        }catch(IOException|RuntimeException failed){return false;}
                    case "cancelled":
                        if(cancellation!=null&&cancellation.cancelled())return true;
                        if(hop!=null)try{hop.requireUnderlyingNetwork(network);}catch(IOException|RuntimeException failed){return true;}
                        return false;
                    case "hashCode":return System.identityHashCode(proxy);
                    case "equals":return proxy==args[0];
                    case "toString":return "SubscriptionNetwork";
                    default:throw new UnsupportedOperationException(method.getName());
                }
            });
            String agent=Subscription.userAgent(compatibility);
            String identity=Subscription.identityJson(address,compatibility);
            String json;
            if(http3){
                Method fetch=api.getMethod(h3ech?"fetchHTTP3EchSubscriptionWithHeaders":"fetchHTTP3SubscriptionWithHeaders",String.class,String.class,String.class,String.class,binding);
                json=(String)fetch.invoke(null,address,doh,agent,identity,callback);
            }else if(fragment){
                Method fetch=api.getMethod("fetchEchFragmentedSubscriptionWithHeaders",String.class,String.class,String.class,String.class,binding);
                json=(String)fetch.invoke(null,address,doh,agent,identity,callback);
            }else if(socksPort!=0&&front==null){
                Method fetch=api.getMethod("fetchEchSubscriptionViaSocksWithHeaders",String.class,String.class,String.class,String.class,int.class,binding);
                json=(String)fetch.invoke(null,address,doh,agent,identity,socksPort,callback);
            }else if(socksPort!=0){
                Method fetch=api.getMethod("fetchFrontedSubscriptionViaSocksWithHeaders",String.class,String.class,String.class,String.class,String.class,String.class,String.class,int.class,int.class,binding);
                json=(String)fetch.invoke(null,address,front.cdn,front.sni,front.host,doh,agent,identity,front.timeoutSeconds,socksPort,callback);
            }else if(front==null){
                Method fetch=api.getMethod("fetchEchSubscriptionWithHeaders",String.class,String.class,String.class,String.class,binding);
                json=(String)fetch.invoke(null,address,doh,agent,identity,callback);
            }else{
                Method fetch=api.getMethod("fetchFrontedSubscriptionWithHeaders",String.class,String.class,String.class,String.class,String.class,String.class,String.class,int.class,binding);
                json=(String)fetch.invoke(null,address,front.cdn,front.sni,front.host,doh,agent,identity,front.timeoutSeconds,callback);
            }
            if(cancellation!=null)cancellation.check();
            if(hop!=null)hop.requireUnderlyingNetwork(network);
            JSONObject result=new JSONObject(json);
            if(http3&&!result.getBoolean("http3"))throw new IOException("HTTP/3 не подтверждён");
            if((h3ech||(!http3&&front==null))&&!result.getBoolean("echAccepted"))throw new IOException("ECH не подтверждён");
            if(front!=null&&!result.getBoolean("fronting"))throw new IOException("Domain Fronting: ответ не подтверждён");
            Map<String,List<String>> headers=new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            JSONObject raw=result.getJSONObject("headers");
            for(Iterator<String> keys=raw.keys();keys.hasNext();){
                String key=keys.next();JSONArray values=raw.getJSONArray(key);
                List<String> list=new ArrayList<>();
                for(int i=0;i<values.length();i++)list.add(values.getString(i));
                headers.put(key,list);
            }
            return Subscription.decodeResult(result.getString("body"),headers,address);
        }catch(ClassNotFoundException|NoSuchMethodException|LinkageError missing){
            throw new IOException(mode+": требуется обновление нативного AAR");
        }catch(InvocationTargetException failure){
            if(cancellation!=null)cancellation.check();
            // Native errors are deliberately fixed strings; do not expose URL tokens.
            Throwable cause=failure.getCause();
            String reason=cause==null?"":cause.getMessage();
            if(reason==null)reason="";
            if(http3)throw new IOException("HTTP/3: не удалось загрузить подписку");
            if(front!=null){
                switch(reason){
                    case "fronting HTTPS connection failed":case "fronting TLS verification failed":throw new IOException("Domain Fronting: защищённое соединение не установлено");
                    case "cross-origin redirect rejected":throw new IOException("Cross-origin redirect rejected");
                    case "unsafe subscription address":throw new IOException("Unsafe subscription address");
                    case "subscription too large":throw new IOException("Subscription too large");
                    default:throw new IOException("Domain Fronting: не удалось загрузить подписку");
                }
            }
            switch(reason){
                case "no supported HTTPS ECH record":throw new IOException("У источника нет совместимой ECH-записи");
                case "DoH request failed":case "DNS response rejected":case "DoH HTTP error":throw new IOException("ECH: ошибка DoH");
                case "ECH HTTPS connection failed":case "ECH not accepted":throw new IOException("ECH: защищённое соединение не установлено");
                default:throw new IOException("Не удалось загрузить подписку через ECH");
            }
        }catch(ReflectiveOperationException|JSONException|RuntimeException invalid){
            throw new IOException(mode+": ошибка нативного загрузчика");
        }
    }
}
