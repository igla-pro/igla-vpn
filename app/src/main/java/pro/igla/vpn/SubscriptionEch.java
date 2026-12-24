package pro.igla.vpn;

import android.net.Network;
import android.os.ParcelFileDescriptor;
import java.io.IOException;
import java.lang.reflect.*;
import java.util.*;
import org.json.*;

/** Standalone ECH transport in the shared Go AAR, independent of VPN services. */
final class SubscriptionEch {
    private SubscriptionEch(){}
    static Subscription.Result fetch(String address,String doh,Network network,Subscription.Cancellation cancellation)throws IOException{
        Subscription.validateUrl(address);
        if(cancellation!=null)cancellation.check();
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
                    case "cancelled":return cancellation!=null&&cancellation.cancelled();
                    case "hashCode":return System.identityHashCode(proxy);
                    case "equals":return proxy==args[0];
                    case "toString":return "SubscriptionNetwork";
                    default:throw new UnsupportedOperationException(method.getName());
                }
            });
            Method fetch=api.getMethod("fetchEchSubscription",String.class,String.class,String.class,binding);
            String json=(String)fetch.invoke(null,address,doh,"igLA-VPN/"+BuildConfig.VERSION_NAME,callback);
            if(cancellation!=null)cancellation.check();
            JSONObject result=new JSONObject(json);
            if(!result.getBoolean("echAccepted"))throw new IOException("ECH не подтверждён");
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
            throw new IOException("ECH-загрузчик: требуется обновление нативного AAR");
        }catch(InvocationTargetException failure){
            if(cancellation!=null)cancellation.check();
            // Native errors are deliberately fixed strings; do not expose URL tokens.
            Throwable cause=failure.getCause();
            String reason=cause==null?"":cause.getMessage();
            if(reason==null)reason="";
            switch(reason){
                case "no supported HTTPS ECH record":throw new IOException("У источника нет совместимой ECH-записи");
                case "DoH request failed":case "DNS response rejected":case "DoH HTTP error":throw new IOException("ECH: ошибка DoH");
                case "ECH HTTPS connection failed":case "ECH not accepted":throw new IOException("ECH: защищённое соединение не установлено");
                default:throw new IOException("Не удалось загрузить подписку через ECH");
            }
        }catch(ReflectiveOperationException|JSONException|RuntimeException invalid){
            throw new IOException("ECH: ошибка нативного загрузчика");
        }
    }
}
