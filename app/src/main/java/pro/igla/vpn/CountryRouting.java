package pro.igla.vpn;

import android.net.Network;
import android.os.SystemClock;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONObject;

/** Opt-in country routing. Standard country presets use VPN for unknown destinations;
 * RU_BLOCKED is explicitly selected split routing and defaults to direct.
 * Unknown countries and automatic lookup errors always use VPN.
 * The IP service receives the ordinary network's public IP, not profile data.
 */
final class CountryRouting {
    private CountryRouting() {}
    private static final String ENDPOINT="https://api.country.is/";
    private static final String[] COMMON_PROXY={
        "youtube.com","youtu.be","googlevideo.com","ytimg.com","youtube-nocookie.com",
        "telegram.org","t.me","telegram.me","telegra.ph","tdesktop.com",
        "instagram.com","cdninstagram.com","facebook.com","fb.com","fbcdn.net","fbsbx.com","messenger.com",
        "whatsapp.com","whatsapp.net","wa.me","threads.net","threads.com",
        "x.com","twitter.com","twimg.com","t.co","discord.com","discord.gg","discordapp.com","discordapp.net",
        "signal.org","signal.art","signal.me","viber.com","linkedin.com","licdn.com",
        "chatgpt.com","openai.com","oaistatic.com","oaiusercontent.com","claude.ai","anthropic.com",
        "wikipedia.org","wikimedia.org","reddit.com","redd.it","redditstatic.com","redditmedia.com"
    };
    private static final String[] CHINA_PROXY={
        "google.com","google.com.hk","googleapis.com","gstatic.com","googleusercontent.com","gmail.com",
        "googlemail.com","ggpht.com","google.cn","blogger.com","blogspot.com","appspot.com",
        "github.com","github.io","githubusercontent.com","githubassets.com","gitlab.com",
        "dropbox.com","dropboxapi.com","dropboxusercontent.com","medium.com","nytimes.com","bbc.com","bbc.co.uk",
        "twitch.tv","ttvnw.net","netflix.com","nflxvideo.net","nflximg.net","spotify.com","spotifycdn.com",
        "pinterest.com","pinimg.com","duckduckgo.com","archive.org","soundcloud.com"
    };
    // Curated restricted services and their service-specific dependencies;
    // not an exhaustive censorship registry. No broad Google/Cloudflare/CDN ranges.
    private static final String[] RUSSIA_BLOCKED_PROXY={
        "youtube.com","youtu.be","googlevideo.com","ytimg.com","youtube-nocookie.com",
        "telegram.org","t.me","telegram.me","telegra.ph","tdesktop.com","telesco.pe",
        "instagram.com","cdninstagram.com","facebook.com","fb.com","fbcdn.net","fbsbx.com","messenger.com",
        "whatsapp.com","whatsapp.net","wa.me",
        "x.com","twitter.com","twimg.com","t.co",
        "discord.com","discord.gg","discordapp.com","discordapp.net","discord.media",
        "signal.org","signal.art","signal.me","viber.com","linkedin.com","licdn.com",
        "snapchat.com","sc-cdn.net","snapkit.com",
        "news.google.com","archive.org","bbc.com","bbc.co.uk","dw.com","meduza.io","newtimes.ru","npr.org"
    };
    // Telegram publishes these service networks at https://core.telegram.org/resources/cidr.txt.
    private static final String[] TELEGRAM_NETWORKS={
        "91.108.56.0/22","91.108.4.0/22","91.108.8.0/22","91.108.16.0/22",
        "91.108.12.0/22","149.154.160.0/20","91.105.192.0/23","91.108.20.0/22","185.76.151.0/24",
        "2001:b28:f23d::/48","2001:b28:f23f::/48","2001:67c:4e8::/48","2001:b28:f23c::/48","2a0a:f280::/32"
    };
    private static final String[] RUSSIA_DIRECT={
        "yandex.ru","ya.ru","vk.com","vk.ru","ok.ru","mail.ru","rutube.ru",
        "gosuslugi.ru","nalog.gov.ru","sberbank.ru","sber.ru","tbank.ru","vtb.ru","alfabank.ru",
        "ozon.ru","wildberries.ru","avito.ru","2gis.ru","rzd.ru"
    };
    private static final String[] CHINA_DIRECT={
        "baidu.com","qq.com","weixin.qq.com","wechat.com","weibo.com","sina.com.cn",
        "taobao.com","tmall.com","jd.com","pinduoduo.com","alipay.com",
        "bilibili.com","iqiyi.com","youku.com","douyin.com","xiaohongshu.com",
        "meituan.com","dianping.com","amap.com","12306.cn","gov.cn"
    };
    static boolean isPreset(RoutingSettings.Mode mode) {
        return mode==RoutingSettings.Mode.COUNTRY_RU||mode==RoutingSettings.Mode.COUNTRY_CN||mode==RoutingSettings.Mode.COUNTRY_AUTO||mode==RoutingSettings.Mode.COUNTRY_RU_BLOCKED;
    }
    static RoutingSettings.Mode forCountry(String country){
        if("RU".equals(country))return RoutingSettings.Mode.COUNTRY_RU;
        if("CN".equals(country))return RoutingSettings.Mode.COUNTRY_CN;
        return RoutingSettings.Mode.COUNTRY_AUTO;
    }
    static List<RoutingSettings.Rule> rules(RoutingSettings.Mode mode){
        List<RoutingSettings.Rule> out=new ArrayList<>();
        if(mode==RoutingSettings.Mode.COUNTRY_AUTO)return out;
        if(!isPreset(mode))throw new IllegalArgumentException("Не страновой пресет");
        if(mode==RoutingSettings.Mode.COUNTRY_RU_BLOCKED){
            add(out,RoutingSettings.Action.PROXY,RUSSIA_BLOCKED_PROXY);
            for(String cidr:TELEGRAM_NETWORKS)out.add(new RoutingSettings.Rule(RoutingSettings.Action.PROXY,RoutingSettings.Kind.IP,cidr));
            return out;
        }
        add(out,RoutingSettings.Action.PROXY,COMMON_PROXY);
        if(mode==RoutingSettings.Mode.COUNTRY_CN)add(out,RoutingSettings.Action.PROXY,CHINA_PROXY);
        add(out,RoutingSettings.Action.DIRECT,mode==RoutingSettings.Mode.COUNTRY_RU?RUSSIA_DIRECT:CHINA_DIRECT);
        return out;
    }
    private static void add(List<RoutingSettings.Rule> out,RoutingSettings.Action action,String[] domains){
        for(String domain:domains)out.add(new RoutingSettings.Rule(action,RoutingSettings.Kind.DOMAIN,domain));
    }
    static String label(RoutingSettings.Mode mode){
        if(mode==RoutingSettings.Mode.COUNTRY_RU)return "Россия";
        if(mode==RoutingSettings.Mode.COUNTRY_RU_BLOCKED)return "Россия — только заблокированные";
        if(mode==RoutingSettings.Mode.COUNTRY_CN)return "Китай";
        return "Весь трафик через VPN";
    }
    private static String details(RoutingSettings.Mode mode,RoutingSettings.Action action){
        List<String> domains=new ArrayList<>();
        for(RoutingSettings.Rule rule:rules(mode))if(rule.action==action)domains.add(rule.value);
        return String.join(", ",domains);
    }
    static String preview(RoutingSettings.Mode mode){
        if(mode==RoutingSettings.Mode.COUNTRY_AUTO)return preview(RoutingSettings.Mode.COUNTRY_RU)+"\n\n"+preview(RoutingSettings.Mode.COUNTRY_CN);
        if(mode==RoutingSettings.Mode.COUNTRY_RU_BLOCKED)return label(mode)+"\nЧерез VPN: "+details(mode,RoutingSettings.Action.PROXY)
            +"\n\nОстальные домены и IP — напрямую. DNS остаётся через VPN. Список не исчерпывающий; дополнительные домены можно указать вручную.";
        return label(mode)+"\nЧерез VPN: "+details(mode,RoutingSettings.Action.PROXY)
            +"\n\nНапрямую: "+details(mode,RoutingSettings.Action.DIRECT)
            +"\n\nНеизвестные домены и IP без совпадения: через VPN.";
    }
    static String lookup(Network network){
        HttpsURLConnection connection=null;
        try{
            long deadline=SystemClock.elapsedRealtime()+3500;
            connection=(HttpsURLConnection)network.openConnection(new URL(ENDPOINT),Proxy.NO_PROXY);
            connection.setRequestMethod("GET");
            connection.setConnectTimeout(1800);
            connection.setReadTimeout(1500);
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setRequestProperty("Accept","application/json");
            if(connection.getResponseCode()!=200)return "";
            ByteArrayOutputStream body=new ByteArrayOutputStream();
            try(InputStream in=connection.getInputStream()){
                byte[] buf=new byte[512];
                int n;
                while((n=in.read(buf))!=-1){
                    if(SystemClock.elapsedRealtime()>deadline||body.size()+n>2048)return "";
                    body.write(buf,0,n);
                }
            }
            if(SystemClock.elapsedRealtime()>deadline)return "";
            String code=new JSONObject(new String(body.toByteArray(),StandardCharsets.UTF_8)).optString("country","").toUpperCase(Locale.ROOT);
            return code.matches("[A-Z]{2}")?code:"";
        }catch(Exception e){return "";}
        finally{if(connection!=null)connection.disconnect();}
    }
}
