package pro.igla.vpn;

import java.util.*;

/** Explicit service ownership only. Never group arbitrary names by substring. */
final class RoutingResourceGroups {
    private static final Map<String,String> domains=new LinkedHashMap<>(),packages=new LinkedHashMap<>();
    static {
        add("YouTube","com.google.android.youtube","youtube.com","youtu.be","googlevideo.com","ytimg.com","youtube-nocookie.com");
        add("Telegram","org.telegram.messenger","telegram.org","t.me","telegram.me","telegra.ph","tdesktop.com","telesco.pe");
        add("Instagram","com.instagram.android","instagram.com","cdninstagram.com");
        add("Facebook","com.facebook.katana","facebook.com","fb.com","fbcdn.net","fbsbx.com");
        add("WhatsApp","com.whatsapp","whatsapp.com","whatsapp.net","wa.me");
        add("X","com.twitter.android","x.com","twitter.com","twimg.com","t.co");
        add("Discord","com.discord","discord.com","discord.gg","discordapp.com","discordapp.net","discord.media");
        add("Signal","org.thoughtcrime.securesms","signal.org","signal.art","signal.me");
        add("LinkedIn","com.linkedin.android","linkedin.com","licdn.com");
        add("ChatGPT","com.openai.chatgpt","chatgpt.com","openai.com","oaistatic.com","oaiusercontent.com");
        add("Reddit","com.reddit.frontpage","reddit.com","redd.it","redditstatic.com","redditmedia.com");
        add("Snapchat","com.snapchat.android","snapchat.com","sc-cdn.net","snapkit.com");
        add("TikTok","com.zhiliaoapp.musically","tiktok.com","tiktokv.com","tiktokcdn.com");
        add("GitHub","com.github.android","github.com","github.io","githubusercontent.com","githubassets.com");
        add("Netflix","com.netflix.mediaclient","netflix.com","nflxvideo.net","nflximg.net");
        add("Spotify","com.spotify.music","spotify.com","spotifycdn.com");
        add("VK","com.vkontakte.android","vk.com","vk.ru");
        add("Яндекс","ru.yandex.searchplugin","yandex.ru","ya.ru");
    }
    private static void add(String name,String pkg,String... hosts){packages.put(name,pkg);for(String host:hosts)domains.put(host,name);}
    static String packageFor(String group){return packages.getOrDefault(group,"");}
    static String group(RoutingSettings.Rule rule){
        if(rule.kind==RoutingSettings.Kind.APP)for(Map.Entry<String,String> item:packages.entrySet())if(item.getValue().equals(rule.value))return item.getKey();
        if(rule.kind==RoutingSettings.Kind.DOMAIN||rule.kind==RoutingSettings.Kind.EXACT)for(Map.Entry<String,String> item:domains.entrySet())
            if(rule.value.equals(item.getKey())||rule.value.endsWith("."+item.getKey()))return item.getValue();
        return "";
    }
}
