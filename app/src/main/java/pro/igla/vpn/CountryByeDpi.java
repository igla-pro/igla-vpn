package pro.igla.vpn;

import android.content.SharedPreferences;
import android.net.Network;
import android.os.SystemClock;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

/** Country is the routing preset, never the VPN endpoint's country. */
final class CountryByeDpi {
    static final int MAX_TARGETS=6, MAX_CONTROL=12;
    static final String SOURCE="https://raw.githubusercontent.com/citizenlab/test-lists/master/lists/";
    private static final String REV="main97bdf6b";
    private static final long TTL=24*60*60*1000L;
    static String country(RoutingSettings.Mode mode){
        if(!CountryRouting.isPreset(mode)||CountryRouting.isAuto(mode))return "";
        return mode.name().substring(8,10);
    }
    static List<String> bundled(String country){
        switch(country){
            case "RU": return Arrays.asList("www.youtube.com","discord.com","www.instagram.com","x.com","www.facebook.com","t.me","www.bbc.com","www.linkedin.com");
            case "CN": return Arrays.asList("www.google.com","www.youtube.com","www.facebook.com","x.com","www.wikipedia.org","t.me","www.bbc.com","www.reddit.com");
            case "IR": return Arrays.asList("www.youtube.com","t.me","www.instagram.com","x.com","www.facebook.com","www.tiktok.com","signal.org","www.paypal.com");
            case "TM": return Arrays.asList("www.youtube.com","www.instagram.com","www.facebook.com","x.com","www.tiktok.com","www.whatsapp.com","www.behance.net","dribbble.com");
            case "MM": return Arrays.asList("www.facebook.com","www.instagram.com","x.com","www.whatsapp.com","signal.org","www.mizzima.com","myanmar-now.org","www.irrawaddy.com");
            case "BY": return Arrays.asList("charter97.org","www.svaboda.org","belsat.eu","nn.by","zerkalo.io","euroradio.fm","gazetaby.com","afn.by");
            case "TR": return Arrays.asList("discord.com","www.roblox.com","www.change.org");
            case "PK": return Arrays.asList("t.me","signal.org","telegram.org");
            default: return Collections.emptyList();
        }
    }
    static List<String> parseCsv(String body){
        Set<String> out=new LinkedHashSet<>();
        for(String line:body.split("\n")){
            String[] cells=line.split(",",3);
            if(cells.length<2||!Arrays.asList("NEWS","SRCH","COMM","GRP","CULTR","HUMR").contains(cells[1].trim()))continue;
            try{
                URI uri=URI.create(cells[0].trim().replaceAll("^\"|\"$",""));
                String host=uri.getHost();
                if(!"https".equalsIgnoreCase(uri.getScheme())||uri.getUserInfo()!=null||uri.getPort()!=-1||host==null)continue;
                host=host.toLowerCase(Locale.ROOT);
                if(!ByeDpiPresets.validSni(host)||host.endsWith(".local")||host.endsWith(".internal")||host.endsWith(".onion"))continue;
                out.add(host);
                if(out.size()==40)break;
            }catch(IllegalArgumentException ignored){}
        }
        return new ArrayList<>(out);
    }
    static List<String> targets(SharedPreferences prefs,String country,Network network,boolean refresh,java.util.function.Consumer<String> progress){
        List<String> local=bundled(country);
        if(local.isEmpty())throw new IllegalArgumentException("Выберите страну маршрутизации");
        String cache="country_targets_"+country;
        String data=prefs.getString(cache,"");
        if(refresh){
            HttpsURLConnection c=null;
            try{
                c=(HttpsURLConnection)network.openConnection(new URL(SOURCE+country.toLowerCase(Locale.ROOT)+".csv"),Proxy.NO_PROXY);
                c.setConnectTimeout(3000);c.setReadTimeout(2000);c.setInstanceFollowRedirects(false);
                long end=SystemClock.elapsedRealtime()+6000;
                if(c.getResponseCode()!=200)throw new IOException("HTTP "+c.getResponseCode());
                ByteArrayOutputStream bytes=new ByteArrayOutputStream();
                try(InputStream in=c.getInputStream()){
                    byte[] buf=new byte[4096];int n;
                    while((n=in.read(buf))!=-1){
                        if(bytes.size()+n>1024*1024||SystemClock.elapsedRealtime()>end)throw new IOException("Лимит загрузки");
                        bytes.write(buf,0,n);
                    }
                }
                List<String> parsed=parseCsv(bytes.toString("UTF-8"));
                if(parsed.isEmpty())throw new IOException("Нет подходящих HTTPS доменов");
                data=String.join("\n",parsed);
                prefs.edit().putString(cache,data).apply();
                progress.accept("Citizen Lab · список обновлён");
            }catch(Exception e){progress.accept("Citizen Lab · "+e.getClass().getSimpleName()+" · резервный список");}
            finally{if(c!=null)c.disconnect();}
        }
        Set<String> set=new LinkedHashSet<>(local);
        for(String item:data.split("\n"))if(ByeDpiPresets.validSni(item))set.add(item);
        List<String> all=new ArrayList<>(set);
        return new ArrayList<>(all.subList(0,Math.min(MAX_CONTROL,all.size())));
    }
    static final class Row {
        final String key;final int hits,total;final long ms;
        Row(String key,int hits,int total,long ms){this.key=key;this.hits=hits;this.total=total;this.ms=ms;}
        boolean passed(){return hits>0&&hits<=total&&ms>=0;}
        String line(){return key+"\t"+hits+"\t"+total+"\t"+ms;}
    }
    static List<Row> rank(List<Row> rows){
        List<Row> out=new ArrayList<>(rows);
        out.sort(Comparator.comparingInt((Row r)->r.hits).reversed().thenComparingLong(r->r.ms));
        return out;
    }
    private static String pref(String country,String network){return "country_strategy_"+REV+"_"+country+"_"+network;}
    static void save(SharedPreferences p,String country,String network,List<Row> rows,boolean complete){
        if(country.isEmpty()||network.isEmpty())return;
        List<String> lines=new ArrayList<>();
        for(Row r:rank(rows))lines.add(r.line());
        String k=pref(country,network);
        p.edit().putString(k,String.join("\n",lines)).putLong(k+"_time",System.currentTimeMillis()).putBoolean(k+"_done",complete).apply();
    }
    static List<Row> read(SharedPreferences p,String country,String network){
        List<Row> rows=new ArrayList<>();
        if(country.isEmpty()||network.isEmpty())return rows;
        String k=pref(country,network);
        long age=System.currentTimeMillis()-p.getLong(k+"_time",0);
        if(age<0||age>TTL)return rows;
        for(String line:p.getString(k,"").split("\n")){
            try{
                String[] a=line.split("\t",-1);
                if(a.length!=4)continue;
                ByeDpiPresets.selected(a[0]);
                rows.add(new Row(a[0],Integer.parseInt(a[1]),Integer.parseInt(a[2]),Long.parseLong(a[3])));
            }catch(RuntimeException ignored){}
        }
        return rank(rows);
    }
    static List<ByeDpiScanner.Strategy> confirmed(SharedPreferences p,String country,String network){
        List<ByeDpiScanner.Strategy> out=new ArrayList<>();
        for(Row r:read(p,country,network))if(r.passed()){
            ByeDpiScanner.Strategy s=ByeDpiPresets.selected(r.key);
            if(s!=null)out.add(s);
        }
        return out;
    }
    static String report(List<Row> rows){
        StringBuilder b=new StringBuilder();
        int good=0;for(Row r:rows)if(r.passed())good++;
        b.append("Подтверждено: ").append(good).append(" · проверено ").append(rows.size()).append("/59\n");
        for(Row r:rank(rows)){
            b.append(ByeDpiPresets.title(r.key)).append(" · ").append(r.hits).append('/').append(r.total);
            if(r.passed())b.append(" · ").append(r.ms).append(" мс");
            b.append('\n');
        }
        return b.toString();
    }
}
