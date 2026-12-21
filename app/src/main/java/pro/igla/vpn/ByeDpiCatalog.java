package pro.igla.vpn;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.*;
import android.os.Handler;
import android.os.Looper;
import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.charset.CodingErrorAction;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/** Public, app-maintainer controlled data only. Never download executable code. */
final class ByeDpiCatalog {
    private static final String URL="https://raw.githubusercontent.com/igla-pro/igla-vpn/refs/heads/feature/awg-byedpi/native-extras/byedpi-strategies.txt";
    private static final long DAY=24L*60*60*1000;
    private static final int LIMIT=8192;
    private static final AtomicBoolean BUSY=new AtomicBoolean();
    private static final List<Consumer<String>> WAITERS=new ArrayList<>();
    private ByeDpiCatalog(){}
    static SharedPreferences prefs(Context c){return c.getSharedPreferences("byedpi_lab",Context.MODE_PRIVATE);}
    static boolean auto(SharedPreferences p){return p.getBoolean("catalog_auto",true);}
    static boolean autoSelect(SharedPreferences p){return p.getBoolean("auto_select",true);}
    static String encode(ByeDpiScanner.Strategy strategy){return strategy.name+"|"+String.join(" ",strategy.args);}
    static void remember(SharedPreferences p,String network,ByeDpiScanner.Strategy strategy,List<String> hosts){
        if(network.isEmpty())return;
        p.edit().putString("winner_"+network,strategy.name).putString("verified_"+network,encode(strategy))
            .putString("verified_hosts_"+network,String.join("\n",hosts)).apply();
    }
    static void forget(SharedPreferences p,String network){
        if(!network.isEmpty())p.edit().remove("winner_"+network).remove("verified_"+network).remove("verified_hosts_"+network).apply();
    }
    static ByeDpiScanner.Strategy verified(SharedPreferences p,String network,List<String> hosts){
        if(network.isEmpty())return null;
        try{
            if(!ByeDpiScanner.hosts(p.getString("verified_hosts_"+network,"")).equals(hosts))return null;
            List<ByeDpiScanner.Strategy> list=ByeDpiScanner.strategies(p.getString("verified_"+network,""));
            return list.size()==1?list.get(0):null;
        }catch(IllegalArgumentException invalid){return null;}
    }
    static List<ByeDpiScanner.Strategy> merged(SharedPreferences p,String manual){
        List<ByeDpiScanner.Strategy> result=new ArrayList<>();
        Set<String> names=new HashSet<>(),args=new HashSet<>();
        add(ByeDpiScanner.strategies(manual),result,names,args);
        String remote=p.getString("catalog_text","");
        if(!remote.isEmpty())try{add(ByeDpiScanner.strategies(remote),result,names,args);}
        catch(IllegalArgumentException ignored){}
        return result;
    }
    private static void add(List<ByeDpiScanner.Strategy> incoming,List<ByeDpiScanner.Strategy> result,Set<String> names,Set<String> args){
        for(ByeDpiScanner.Strategy item:incoming){
            String parameters=String.join(" ",item.args);
            if(result.size()==20)break;
            if(names.contains(item.name)||args.contains(parameters))continue;
            names.add(item.name);args.add(parameters);result.add(item);
        }
    }
    static String status(SharedPreferences p){
        long success=p.getLong("catalog_success",0L);
        String count;
        try{count=ByeDpiScanner.strategies(p.getString("catalog_text","")).size()+" стратегий из каталога";}
        catch(IllegalArgumentException e){count="Встроенный список";}
        return count+(success>0?" · "+java.text.DateFormat.getDateTimeInstance().format(new java.util.Date(success)):" · каталог ещё не загружен");
    }
    static void refreshExternal(Context context,Consumer<String> callback){
        Context c=context.getApplicationContext();
        if(ScanNetwork.current(c).isEmpty()){report(callback,"Для обновления нужна обычная сеть без VPN");return;}
        Thread worker=new Thread(()->{
            String result;
            try{
                ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
                Network n=cm.getActiveNetwork();
                String fingerprint=ScanNetwork.current(c);
                if(n==null||fingerprint.isEmpty())throw new IOException();
                HttpURLConnection conn=(HttpURLConnection)n.openConnection(new URL(ByeDpiPresets.SOURCE),java.net.Proxy.NO_PROXY);
                conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(7000);conn.setReadTimeout(7000);
                conn.setUseCaches(false);
                String raw;
                try{
                    if(conn.getResponseCode()!=200||conn.getContentLengthLong()>32768)throw new IOException();
                    ByteArrayOutputStream out=new ByteArrayOutputStream();
                    try(InputStream in=conn.getInputStream()){
                        byte[] buffer=new byte[1024];int len;long end=android.os.SystemClock.elapsedRealtime()+12000L;
                        while((len=in.read(buffer))!=-1){
                            if(out.size()+len>32768||android.os.SystemClock.elapsedRealtime()>end)throw new IOException();
                            out.write(buffer,0,len);
                        }
                    }
                    raw=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(out.toByteArray())).toString();
                }finally{conn.disconnect();}
                List<ByeDpiPresets.Entry> list=ByeDpiPresets.external(raw);
                if(!n.equals(cm.getActiveNetwork())||!ScanNetwork.matches(fingerprint,ScanNetwork.current(c)))throw new IOException();
                if(!prefs(c).edit().putString("external_presets",raw).commit())throw new IOException();
                result="Обновлено: "+list.size()+" пресетов ByeByeDPI";
            }catch(Exception failed){result="Каталог ByeByeDPI недоступен · сохранён прежний список";}
            report(callback,result);
        },"igla-external-presets");worker.setDaemon(true);worker.start();
    }
    private static void report(Consumer<String> callback,String message){
        if(callback!=null)new Handler(Looper.getMainLooper()).post(()->callback.accept(message));
    }
    static void refresh(Context context,boolean force,Consumer<String> callback){
        Context c=context.getApplicationContext();SharedPreferences p=prefs(c);
        long now=System.currentTimeMillis(),last=p.getLong("catalog_attempt",0L);
        synchronized(WAITERS){
            if(BUSY.get()){
                if(callback!=null)WAITERS.add(callback);
                return;
            }
            if(!force&&(!auto(p)||(now>=last&&now-last<DAY))){report(callback,status(p));return;}
            if(!ByeDpiScanner.available(c)||ScanNetwork.current(c).isEmpty()){report(callback,"Для обновления нужна обычная сеть без VPN");return;}
            BUSY.set(true);
            if(callback!=null)WAITERS.add(callback);
            p.edit().putLong("catalog_attempt",now).apply();
        }
        Thread worker=new Thread(()->{
            String result;
            try{
                ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
                Network n=cm.getActiveNetwork();
                String fingerprint=ScanNetwork.current(c);
                if(n==null||fingerprint.isEmpty())throw new IOException();
                HttpURLConnection connection=(HttpURLConnection)n.openConnection(new URL(URL),java.net.Proxy.NO_PROXY);
                connection.setInstanceFollowRedirects(false);connection.setConnectTimeout(7000);connection.setReadTimeout(7000);
                connection.setUseCaches(false);connection.setRequestProperty("Accept","text/plain");
                connection.setRequestProperty("User-Agent","igLA-VPN-ByeDPI");
                String decoded;
                try{
                    if(connection.getResponseCode()!=200||connection.getContentLengthLong()>LIMIT)throw new IOException();
                    ByteArrayOutputStream bytes=new ByteArrayOutputStream();
                    try(InputStream in=connection.getInputStream()){
                        byte[] buffer=new byte[1024];int len;long end=android.os.SystemClock.elapsedRealtime()+12000L;
                        while((len=in.read(buffer))!=-1){
                            if(bytes.size()+len>LIMIT||android.os.SystemClock.elapsedRealtime()>end)throw new IOException();
                            bytes.write(buffer,0,len);
                        }
                    }
                    decoded=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes.toByteArray())).toString();
                }finally{connection.disconnect();}
                if(decoded.codePoints().anyMatch(ch->Character.isISOControl(ch)&&ch!='\n'&&ch!='\r'&&ch!='\t'))throw new IOException();
                List<ByeDpiScanner.Strategy> list=ByeDpiScanner.strategies(decoded);
                List<String> safe=new ArrayList<>();for(ByeDpiScanner.Strategy item:list)safe.add(encode(item));
                if(!n.equals(cm.getActiveNetwork())||!ScanNetwork.matches(fingerprint,ScanNetwork.current(c)))throw new IOException();
                p.edit().putString("catalog_text",String.join("\n",safe)).putLong("catalog_success",System.currentTimeMillis()).apply();
                result=status(p);
            }catch(Exception failure){result="Каталог недоступен · сохранён прежний список";}
            List<Consumer<String>> callbacks;
            synchronized(WAITERS){callbacks=new ArrayList<>(WAITERS);WAITERS.clear();BUSY.set(false);}
            for(Consumer<String> listener:callbacks)report(listener,result);
        },"igla-byedpi-catalog");worker.setDaemon(true);worker.start();
    }
}

