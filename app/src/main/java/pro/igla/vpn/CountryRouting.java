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
 * Explicit blocked-only modes use direct fallback; unresolved auto always uses VPN.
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
    private static final String[] IRAN_BLOCKED_PROXY={
        "youtube.com","youtu.be","googlevideo.com","ytimg.com","youtube-nocookie.com",
        "telegram.org","t.me","telegram.me","telegra.ph","tdesktop.com","telesco.pe",
        "instagram.com","cdninstagram.com","facebook.com","fb.com","fbcdn.net","fbsbx.com","messenger.com",
        "x.com","twitter.com","twimg.com","t.co","signal.org","signal.art","signal.me","viber.com",
        "snapchat.com","sc-cdn.net","snapkit.com","tiktok.com","tiktokv.com","tiktokcdn.com",
        "joinclubhouse.com","clubhouse.com","waze.com","blogspot.com","blogger.com","paypal.com"
    };
    private static final String[] TURKMENISTAN_BLOCKED_PROXY={
        "youtube.com","youtu.be","googlevideo.com","ytimg.com","youtube-nocookie.com",
        "instagram.com","cdninstagram.com","facebook.com","fb.com","fbcdn.net","fbsbx.com","messenger.com",
        "x.com","twitter.com","twimg.com","t.co","tiktok.com","tiktokv.com","tiktokcdn.com",
        "whatsapp.com","whatsapp.net","wa.me","behance.net","dribbble.com"
    };
    private static final String[] MYANMAR_BLOCKED_PROXY={
        "facebook.com","fb.com","fbcdn.net","fbsbx.com","messenger.com","instagram.com","cdninstagram.com",
        "x.com","twitter.com","twimg.com","t.co","whatsapp.com","whatsapp.net","wa.me",
        "signal.org","signal.art","signal.me","mizzima.com","dvb.no","myanmar-now.org","yktnews.com",
        "tachileik.net","myitkyinanewsjournal.com","irrawaddy.com"
    };
    private static final String[] BELARUS_BLOCKED_PROXY={
        "afn.by","charter97.org","svaboda2.net","svaboda.org","gazetaby.com","eurobelarus.info",
        "belsat.eu","belarus.regnum.ru","vkurier.by","moyby.com","nn.by","nashaniva.com","zerkalo.io",
        "tut.by","euroradio.fm"
    };
    private static final String[] TURKEY_BLOCKED_PROXY={
        "discord.com","discord.gg","discordapp.com","discordapp.net","discord.media",
        "roblox.com","rbxcdn.com","change.org"
    };
    private static final String[] PAKISTAN_BLOCKED_PROXY={
        "telegram.org","t.me","telegram.me","telegra.ph","tdesktop.com","telesco.pe",
        "signal.org","signal.art","signal.me"
    };
    private static final String[] CHINA_BLOCKED_PROXY={
        "youtube.com","youtu.be","googlevideo.com","ytimg.com","youtube-nocookie.com",
        "telegram.org","t.me","telegram.me","telegra.ph","tdesktop.com","telesco.pe",
        "instagram.com","cdninstagram.com","facebook.com","fb.com","fbcdn.net","fbsbx.com","messenger.com",
        "whatsapp.com","whatsapp.net","wa.me","x.com","twitter.com","twimg.com","t.co",
        "signal.org","signal.art","signal.me","snapchat.com","sc-cdn.net","snapkit.com",
        "joinclubhouse.com","clubhouse.com","line.me","line-apps.com","pinterest.com","pinimg.com",
        "reddit.com","redd.it","redditstatic.com","redditmedia.com","wikipedia.org","wikimedia.org",
        "google.com","google.com.hk","googleapis.com","gstatic.com","googleusercontent.com","gmail.com",
        "googlemail.com","ggpht.com","nytimes.com","reuters.com","wsj.com","abc.net.au","bbc.com","bbc.co.uk",
        "amnesty.org","hrw.org","freedomhouse.org","chinadigitaltimes.net"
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
        "meituan.com","dianping.com","amap.com","12306.cn","gov.cn",
        "ctrip.com","fliggy.com","suning.com","vip.com","10086.cn","10010.com","189.cn"
    };
    // Deliberately explicit domestic service domains; never bypass an entire
    // country TLD, shared CDN, cloud network or foreign domain by default.
    private static final String[] IRAN_DIRECT={
        "digikala.com","divar.ir","sheypoor.com","snapp.ir","aparat.com","irancell.ir"
    };
    private static final String[] TURKMENISTAN_DIRECT={
        "e.gov.tm","tmcell.tm","telecom.tm","metbugat.gov.tm","turkmenportal.com",
        "turkmenistanairlines.tm","turkmenpost.gov.tm"
    };
    private static final String[] MYANMAR_DIRECT={
        "mpt.com.mm","wavemoney.com.mm","kbzpay.com","kbzbank.com"
    };
    private static final String[] BELARUS_DIRECT={
        "onliner.by","21vek.by","belpost.by","belarus.by","export.by"
    };
    private static final String[] TURKEY_DIRECT={
        "turkiye.gov.tr","turktelekom.com.tr","turkcell.com.tr","ptt.gov.tr",
        "trendyol.com","hepsiburada.com","sahibinden.com"
    };
    private static final String[] PAKISTAN_DIRECT={
        "nadra.gov.pk","pakpost.gov.pk","daraz.pk","easypaisa.com.pk","jazzcash.com.pk"
    };
    static boolean isAuto(RoutingSettings.Mode mode){
        return mode==RoutingSettings.Mode.COUNTRY_AUTO||mode==RoutingSettings.Mode.COUNTRY_AUTO_BLOCKED;
    }
    static boolean isBlockedOnly(RoutingSettings.Mode mode){
        switch(mode){
            case COUNTRY_RU_BLOCKED: case COUNTRY_IR_BLOCKED: case COUNTRY_TM_BLOCKED:
            case COUNTRY_MM_BLOCKED: case COUNTRY_BY_BLOCKED: case COUNTRY_TR_BLOCKED:
            case COUNTRY_PK_BLOCKED: case COUNTRY_CN_BLOCKED: return true;
            default: return false;
        }
    }
    static boolean isExceptions(RoutingSettings.Mode mode){
        switch(mode){
            case COUNTRY_RU: case COUNTRY_CN: case COUNTRY_IR: case COUNTRY_TM:
            case COUNTRY_MM: case COUNTRY_BY: case COUNTRY_TR: case COUNTRY_PK: return true;
            default: return false;
        }
    }
    static boolean isPreset(RoutingSettings.Mode mode){
        return isExceptions(mode)||isAuto(mode)||isBlockedOnly(mode);
    }
    static RoutingSettings.Mode forCountry(String country){return forCountry(country,false);}
    static RoutingSettings.Mode forCountry(String country,boolean blockedOnly){
        // China prefers exceptions in either automatic mode because
        // cross-border destinations may be slow even without a domain block.
        if("CN".equals(country))return RoutingSettings.Mode.COUNTRY_CN;
        if(!blockedOnly){
            switch(country){
                case "RU": return RoutingSettings.Mode.COUNTRY_RU;
                case "IR": return RoutingSettings.Mode.COUNTRY_IR;
                case "TM": return RoutingSettings.Mode.COUNTRY_TM;
                case "MM": return RoutingSettings.Mode.COUNTRY_MM;
                case "BY": return RoutingSettings.Mode.COUNTRY_BY;
                case "TR": return RoutingSettings.Mode.COUNTRY_TR;
                case "PK": return RoutingSettings.Mode.COUNTRY_PK;
                default: return RoutingSettings.Mode.COUNTRY_AUTO;
            }
        }
        switch(country){
            case "RU": return RoutingSettings.Mode.COUNTRY_RU_BLOCKED;
            case "IR": return RoutingSettings.Mode.COUNTRY_IR_BLOCKED;
            case "TM": return RoutingSettings.Mode.COUNTRY_TM_BLOCKED;
            case "MM": return RoutingSettings.Mode.COUNTRY_MM_BLOCKED;
            case "BY": return RoutingSettings.Mode.COUNTRY_BY_BLOCKED;
            case "TR": return RoutingSettings.Mode.COUNTRY_TR_BLOCKED;
            case "PK": return RoutingSettings.Mode.COUNTRY_PK_BLOCKED;
            default: return RoutingSettings.Mode.COUNTRY_AUTO;
        }
    }
    private static String[] blockedDomains(RoutingSettings.Mode mode){
        switch(mode){
            case COUNTRY_RU_BLOCKED: return RUSSIA_BLOCKED_PROXY;
            case COUNTRY_IR_BLOCKED: return IRAN_BLOCKED_PROXY;
            case COUNTRY_TM_BLOCKED: return TURKMENISTAN_BLOCKED_PROXY;
            case COUNTRY_MM_BLOCKED: return MYANMAR_BLOCKED_PROXY;
            case COUNTRY_BY_BLOCKED: return BELARUS_BLOCKED_PROXY;
            case COUNTRY_TR_BLOCKED: return TURKEY_BLOCKED_PROXY;
            case COUNTRY_PK_BLOCKED: return PAKISTAN_BLOCKED_PROXY;
            case COUNTRY_CN_BLOCKED: return CHINA_BLOCKED_PROXY;
            default: throw new IllegalArgumentException("Не пресет блокировок");
        }
    }
    private static RoutingSettings.Mode blockedVariant(RoutingSettings.Mode mode){
        switch(mode){
            case COUNTRY_RU: return RoutingSettings.Mode.COUNTRY_RU_BLOCKED;
            case COUNTRY_CN: return RoutingSettings.Mode.COUNTRY_CN_BLOCKED;
            case COUNTRY_IR: return RoutingSettings.Mode.COUNTRY_IR_BLOCKED;
            case COUNTRY_TM: return RoutingSettings.Mode.COUNTRY_TM_BLOCKED;
            case COUNTRY_MM: return RoutingSettings.Mode.COUNTRY_MM_BLOCKED;
            case COUNTRY_BY: return RoutingSettings.Mode.COUNTRY_BY_BLOCKED;
            case COUNTRY_TR: return RoutingSettings.Mode.COUNTRY_TR_BLOCKED;
            case COUNTRY_PK: return RoutingSettings.Mode.COUNTRY_PK_BLOCKED;
            default: throw new IllegalArgumentException("Не пресет исключений");
        }
    }
    private static String[] directDomains(RoutingSettings.Mode mode){
        switch(mode){
            case COUNTRY_RU: return RUSSIA_DIRECT;
            case COUNTRY_CN: return CHINA_DIRECT;
            case COUNTRY_IR: return IRAN_DIRECT;
            case COUNTRY_TM: return TURKMENISTAN_DIRECT;
            case COUNTRY_MM: return MYANMAR_DIRECT;
            case COUNTRY_BY: return BELARUS_DIRECT;
            case COUNTRY_TR: return TURKEY_DIRECT;
            case COUNTRY_PK: return PAKISTAN_DIRECT;
            default: throw new IllegalArgumentException("Не пресет исключений");
        }
    }
    static List<RoutingSettings.Rule> rules(RoutingSettings.Mode mode){
        List<RoutingSettings.Rule> out=new ArrayList<>();
        if(isAuto(mode))return out;
        if(!isPreset(mode))throw new IllegalArgumentException("Не страновой пресет");
        RoutingSettings.Mode blocked=isBlockedOnly(mode)?mode:blockedVariant(mode);
        add(out,RoutingSettings.Action.PROXY,blockedDomains(blocked));
        // Full-VPN fallback already covers unmatched IPs; preserve existing split DNS semantics there.
        if(isBlockedOnly(mode)&&(blocked==RoutingSettings.Mode.COUNTRY_RU_BLOCKED||blocked==RoutingSettings.Mode.COUNTRY_IR_BLOCKED
                ||blocked==RoutingSettings.Mode.COUNTRY_PK_BLOCKED||blocked==RoutingSettings.Mode.COUNTRY_CN_BLOCKED))
            for(String cidr:TELEGRAM_NETWORKS)out.add(new RoutingSettings.Rule(RoutingSettings.Action.PROXY,RoutingSettings.Kind.IP,cidr));
        if(isBlockedOnly(mode))return out;
        // Retain previous explicit VPN domain preferences in RU/CN modes.
        if(mode==RoutingSettings.Mode.COUNTRY_RU||mode==RoutingSettings.Mode.COUNTRY_CN)
            add(out,RoutingSettings.Action.PROXY,COMMON_PROXY);
        if(mode==RoutingSettings.Mode.COUNTRY_CN)add(out,RoutingSettings.Action.PROXY,CHINA_PROXY);
        add(out,RoutingSettings.Action.DIRECT,directDomains(mode));
        return out;
    }
    private static void add(List<RoutingSettings.Rule> out,RoutingSettings.Action action,String[] domains){
        for(String domain:domains){
            boolean exists=false;
            for(RoutingSettings.Rule rule:out)if(rule.action==action&&rule.kind==RoutingSettings.Kind.DOMAIN&&rule.value.equals(domain)){exists=true;break;}
            if(!exists)out.add(new RoutingSettings.Rule(action,RoutingSettings.Kind.DOMAIN,domain));
        }
    }
    static RoutingSettings.Mode[] manualModes(){
        return new RoutingSettings.Mode[]{RoutingSettings.Mode.COUNTRY_BY_BLOCKED,RoutingSettings.Mode.COUNTRY_BY,
            RoutingSettings.Mode.COUNTRY_IR_BLOCKED,RoutingSettings.Mode.COUNTRY_IR,
            RoutingSettings.Mode.COUNTRY_CN_BLOCKED,RoutingSettings.Mode.COUNTRY_CN,
            RoutingSettings.Mode.COUNTRY_MM_BLOCKED,RoutingSettings.Mode.COUNTRY_MM,
            RoutingSettings.Mode.COUNTRY_PK_BLOCKED,RoutingSettings.Mode.COUNTRY_PK,
            RoutingSettings.Mode.COUNTRY_RU_BLOCKED,RoutingSettings.Mode.COUNTRY_RU,
            RoutingSettings.Mode.COUNTRY_TM_BLOCKED,RoutingSettings.Mode.COUNTRY_TM,
            RoutingSettings.Mode.COUNTRY_TR_BLOCKED,RoutingSettings.Mode.COUNTRY_TR};
    }
    static RoutingSettings.Mode manualForCountry(String country,boolean blockedOnly){
        RoutingSettings.Mode mode=forCountry(country,false);
        return isExceptions(mode)&&blockedOnly?blockedVariant(mode):mode;
    }
    static RoutingSettings.Mode variant(RoutingSettings.Mode mode,boolean blockedOnly){
        switch(mode){
            case COUNTRY_BY: case COUNTRY_BY_BLOCKED: return blockedOnly?RoutingSettings.Mode.COUNTRY_BY_BLOCKED:RoutingSettings.Mode.COUNTRY_BY;
            case COUNTRY_IR: case COUNTRY_IR_BLOCKED: return blockedOnly?RoutingSettings.Mode.COUNTRY_IR_BLOCKED:RoutingSettings.Mode.COUNTRY_IR;
            case COUNTRY_CN: case COUNTRY_CN_BLOCKED: return blockedOnly?RoutingSettings.Mode.COUNTRY_CN_BLOCKED:RoutingSettings.Mode.COUNTRY_CN;
            case COUNTRY_MM: case COUNTRY_MM_BLOCKED: return blockedOnly?RoutingSettings.Mode.COUNTRY_MM_BLOCKED:RoutingSettings.Mode.COUNTRY_MM;
            case COUNTRY_PK: case COUNTRY_PK_BLOCKED: return blockedOnly?RoutingSettings.Mode.COUNTRY_PK_BLOCKED:RoutingSettings.Mode.COUNTRY_PK;
            case COUNTRY_RU: case COUNTRY_RU_BLOCKED: return blockedOnly?RoutingSettings.Mode.COUNTRY_RU_BLOCKED:RoutingSettings.Mode.COUNTRY_RU;
            case COUNTRY_TM: case COUNTRY_TM_BLOCKED: return blockedOnly?RoutingSettings.Mode.COUNTRY_TM_BLOCKED:RoutingSettings.Mode.COUNTRY_TM;
            case COUNTRY_TR: case COUNTRY_TR_BLOCKED: return blockedOnly?RoutingSettings.Mode.COUNTRY_TR_BLOCKED:RoutingSettings.Mode.COUNTRY_TR;
            default: return mode;
        }
    }
    static String question(String country){
        switch(country){
            case "BY": return "🇧🇾 Вы находитесь в Беларуси?";
            case "IR": return "🇮🇷 Вы находитесь в Иране?";
            case "CN": return "🇨🇳 Вы находитесь в Китае?";
            case "MM": return "🇲🇲 Вы находитесь в Мьянме?";
            case "PK": return "🇵🇰 Вы находитесь в Пакистане?";
            case "RU": return "🇷🇺 Вы находитесь в России?";
            case "TM": return "🇹🇲 Вы находитесь в Туркменистане?";
            case "TR": return "🇹🇷 Вы находитесь в Турции?";
            default: return "";
        }
    }
    static String label(RoutingSettings.Mode mode){
        String name;
        switch(mode){
            case COUNTRY_BY: case COUNTRY_BY_BLOCKED: name="🇧🇾 Беларусь";break;
            case COUNTRY_IR: case COUNTRY_IR_BLOCKED: name="🇮🇷 Иран";break;
            case COUNTRY_CN: case COUNTRY_CN_BLOCKED: name="🇨🇳 Китай";break;
            case COUNTRY_MM: case COUNTRY_MM_BLOCKED: name="🇲🇲 Мьянма";break;
            case COUNTRY_PK: case COUNTRY_PK_BLOCKED: name="🇵🇰 Пакистан";break;
            case COUNTRY_RU: case COUNTRY_RU_BLOCKED: name="🇷🇺 Россия";break;
            case COUNTRY_TM: case COUNTRY_TM_BLOCKED: name="🇹🇲 Туркменистан";break;
            case COUNTRY_TR: case COUNTRY_TR_BLOCKED: name="🇹🇷 Турция";break;
            default: return "Весь трафик через VPN";
        }
        return name+(isBlockedOnly(mode)?" — только заблокированные":" — всё, кроме местных");
    }
    private static String details(RoutingSettings.Mode mode,RoutingSettings.Action action){
        List<String> domains=new ArrayList<>();
        for(RoutingSettings.Rule rule:rules(mode))if(rule.action==action)domains.add(rule.value);
        return String.join(", ",domains);
    }
    static String preview(RoutingSettings.Mode mode){
        if(mode==RoutingSettings.Mode.COUNTRY_AUTO){
            List<String> previews=new ArrayList<>();
            for(RoutingSettings.Mode candidate:RoutingSettings.Mode.values())
                if(isExceptions(candidate))previews.add(preview(candidate));
            return "Авто по IP: VPN для всех, кроме указанных местных доменов; неизвестная страна — весь VPN.\n\n"+String.join("\n\n",previews);
        }
        if(mode==RoutingSettings.Mode.COUNTRY_AUTO_BLOCKED){
            List<String> previews=new ArrayList<>();
            for(RoutingSettings.Mode candidate:RoutingSettings.Mode.values())
                if(isBlockedOnly(candidate)&&candidate!=RoutingSettings.Mode.COUNTRY_CN_BLOCKED)previews.add(preview(candidate));
            previews.add(preview(RoutingSettings.Mode.COUNTRY_CN));
            return "Авто по IP: страна из списка — её блокировки; Китай — исключения местных сервисов; неизвестная страна — весь VPN.\n\n"+String.join("\n\n",previews);
        }
        if(isBlockedOnly(mode))return label(mode)+"\nЧерез VPN: "+details(mode,RoutingSettings.Action.PROXY)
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
