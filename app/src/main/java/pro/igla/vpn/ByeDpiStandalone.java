package pro.igla.vpn;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;
import org.json.*;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.function.BooleanSupplier;

/** Standalone TCP-only ByeDPI. sing-box provides TUN and DNS, not a remote VPN. */
final class ByeDpiStandalone {
    static final class Request {
        final ByeDpiScanner.Strategy strategy;
        final List<String> hosts;
        final String network;
        Request(ByeDpiScanner.Strategy strategy,List<String> hosts,String network){
            this.strategy=strategy;this.hosts=Collections.unmodifiableList(new ArrayList<>(hosts));this.network=network;
        }
    }
    static String compile(String config)throws JSONException{
        JSONObject root=new JSONObject(config);
        JSONArray out=root.getJSONArray("outbounds");
        if(out.length()!=1)throw new JSONException("ByeDPI: unexpected outbounds");
        JSONObject proxy=out.getJSONObject(0);
        if(!"proxy".equals(proxy.optString("tag"))||!"socks".equals(proxy.optString("type"))
            ||!"127.0.0.1".equals(proxy.optString("server")))throw new JSONException("ByeDPI: expected loopback SOCKS");
        proxy.put("network","tcp");
        root.put("dns",new JSONObject().put("servers",new JSONArray().put(new JSONObject()
            .put("type","https").put("tag","vpn-dns").put("server","1.1.1.1").put("server_port",443)
            .put("path","/dns-query").put("detour","proxy"))).put("final","vpn-dns"));
        root.put("route",new JSONObject().put("auto_detect_interface",true).put("final","proxy")
            .put("rules",new JSONArray()
                .put(new JSONObject().put("inbound","tun").put("port",53).put("action","hijack-dns"))
                .put(new JSONObject().put("network","udp").put("action","reject"))
                .put(new JSONObject().put("action","resolve").put("server","vpn-dns"))));
        return root.toString();
    }
    static long verifyRouted(TunnelService service,List<String> hosts,BooleanSupplier cancelled)throws Exception{
        ConnectivityManager cm=service.getSystemService(ConnectivityManager.class);
        Network n=new TunTraffic(service,cancelled).awaitVpn();
        long sum=0;
        for(String host:hosts){
            check(cm,n,cancelled);
            long start=SystemClock.elapsedRealtime();
            HttpURLConnection c=(HttpURLConnection)n.openConnection(new URL("https://"+host+"/"),Proxy.NO_PROXY);
            c.setConnectTimeout(6000);c.setReadTimeout(6000);c.setInstanceFollowRedirects(false);c.setUseCaches(false);
            c.setRequestProperty("User-Agent","igLA-VPN-Diagnostic");
            try{
                int status=c.getResponseCode();
                if(status<200||status>=400)throw new IOException("ByeDPI: HTTPS-проверка не пройдена");
                check(cm,n,cancelled);
                sum+=Math.max(1,SystemClock.elapsedRealtime()-start);
            }finally{c.disconnect();}
        }
        return sum/hosts.size();
    }
    private static void check(ConnectivityManager cm,Network n,BooleanSupplier cancelled)throws IOException{
        NetworkCapabilities caps=cm.getNetworkCapabilities(n);
        if(cancelled.getAsBoolean()||!n.equals(cm.getActiveNetwork())||caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("ByeDPI: сеть VPN изменилась");
    }
}
