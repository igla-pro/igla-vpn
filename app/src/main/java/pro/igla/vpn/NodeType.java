package pro.igla.vpn;

import java.net.URI;
import java.util.*;

/** Storage category, independent of transport capabilities. */
enum NodeType {
    VPN("", "VPN", "Все VPN"), PROXY("@proxy","Proxy","Все Proxies"),
    RELAY("@relay","Relay","Все Relays"), DNS("@dns","DNS","Все DNS");
    final String viewId,label,allLabel;
    NodeType(String id,String label,String all){viewId=id;this.label=label;allLabel=all;}
    static NodeType of(String protocol){
        switch(protocol){
            case "socks":case "socks4":case "socks4a":case "socks5":case "http":case "https":case "ssh":return PROXY;
            case "turn":case "turns":case "igla-relay":return RELAY;
            case "dns":case "dns+tcp":case "doh":case "dot":case "doq":case "doh3":case "sdns":return DNS;
            default:return VPN;
        }
    }
    static NodeType of(Profile p){return of(p.protocol);}
    // Transport family remains independent of subscription grouping and engine availability.
    static NodeType category(NodeType type){return type==PROXY?VPN:type;}
    static NodeType category(Profile profile){return category(of(profile));}
    static final NodeType[] SUBSCRIPTION_TYPES={VPN,RELAY,DNS};
    static boolean vpn(Profile p){return category(p)==VPN;}
    static NodeType view(String id){for(NodeType t:values())if(t.viewId.equals(id))return category(t);return null;}
    static NodeType homogeneous(List<Profile> profiles){
        if(profiles.isEmpty())throw new IllegalArgumentException("Нет элементов для импорта");
        NodeType type=category(profiles.get(0));
        for(Profile p:profiles)if(category(p)!=type)throw new IllegalArgumentException("Смешанный список: разделите элементы на VPN, Relay и DNS");
        return type;
    }
    static Set<String> members(List<Profile> pool,Set<String> ids,NodeType type){
        Set<String> result=new LinkedHashSet<>();
        for(Profile p:pool){String id=ProfileList.identity(p);if(ids.contains(id)&&category(p)==type)result.add(id);}
        return result;
    }
    static boolean reserved(String name){if(ProfileList.groupKey(SubscriptionSources.ADDED_TITLE).equals(ProfileList.groupKey(name)))return true;for(NodeType t:values())if(ProfileList.groupKey(t.allLabel).equals(ProfileList.groupKey(name)))return true;return false;}
    static boolean isDoh(String raw){
        try{URI u=URI.create(raw);return "https".equalsIgnoreCase(u.getScheme())&&"/dns-query".equals(u.getPath())&&u.getHost()!=null;}catch(Exception invalid){return false;}
    }
}
