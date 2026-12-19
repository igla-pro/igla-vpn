package pro.igla.vpn;

import java.util.Map;
import java.util.Locale;
import java.util.Objects;

/** Normalize only known share-link aliases; never change a provider's security intent silently. */
final class TransportCompatibility {
    private TransportCompatibility(){}
    static void alias(Map<String,String> q,String canonical,String alternative) throws XrayConfig.InvalidProfile {
        if(!q.containsKey(alternative))return;
        String value=q.get(alternative);
        if(q.containsKey(canonical)&&!Objects.equals(q.get(canonical),value))
            throw new XrayConfig.InvalidProfile("Конфликт параметров профиля");
        q.put(canonical,value);
    }
    static void common(Map<String,String> q) throws XrayConfig.InvalidProfile {
        for(String[] pair:new String[][]{{"type","network"},{"sni","serverName"},{"pbk","publicKey"},{"sid","shortId"}})
            alias(q,pair[0],pair[1]);
        if(q.containsKey("type")){
            String t=q.get("type").toLowerCase(Locale.ROOT);
            q.put("type",t.equals("splithttp")?"xhttp":t.equals("websocket")?"ws":t);
        }
        // Empty optional flow/header markers are commonly emitted by exporters.
        // Their absence has the same protocol meaning; never relax TLS validation.
        for(String key:new String[]{"flow","headerType"})if("".equals(q.get(key)))q.remove(key);
        for(String key:new String[]{"insecure","allowInsecure"}){
            String value=q.get(key);
            if(value!=null&&!value.equals("0")&&!value.equalsIgnoreCase("false"))
                throw new XrayConfig.InvalidProfile("Проверка TLS обязательна");
        }
    }
    static boolean requestsInsecureHysteria2(Profile p){
        if(!"hy2".equals(p.protocol)&&!"hysteria2".equals(p.protocol))return false;
        Map<String,String> q=DpiOptions.serverValues(p);
        for(String key:new String[]{"insecure","allowInsecure"}){
            String value=q.get(key);
            if("1".equals(value)||"true".equalsIgnoreCase(value))return true;
        }
        return false;
    }
    /** Try a stricter TLS connection at runtime without altering the saved
     * subscription, or allowing certificate verification to be disabled. */
    static Profile verifiedHysteria2(Profile p){
        if(!requestsInsecureHysteria2(p))return p;
        Map<String,String> q=DpiOptions.serverValues(p), changes=new java.util.LinkedHashMap<>();
        for(String key:new String[]{"insecure","allowInsecure"}){
            String value=q.get(key);
            if("1".equals(value)||"true".equalsIgnoreCase(value))changes.put(key,"0");
        }
        return DpiOptions.edit(p,changes);
    }
    static final String VERIFIED_HY2_NOTICE="HY2: профиль запрашивает отключение проверки TLS; проверка сертификата сохранена";
    static void quic(Map<String,String> q,String protocol) throws XrayConfig.InvalidProfile {
        if(protocol.equals("tuic")){
            alias(q,"congestion_control","congestionControl");
            alias(q,"udp_relay_mode","udpRelayMode");
            enumValue(q,"congestion_control","cubic","new_reno","bbr");
            enumValue(q,"udp_relay_mode","native","quic");
        }else if(protocol.equals("hy2")||protocol.equals("hysteria2")){
            alias(q,"upmbps","upMbps");
            alias(q,"downmbps","downMbps");
            alias(q,"hopInterval","hop_interval");
            for(String key:new String[]{"upmbps","downmbps"}){
                if(!q.containsKey(key))continue;
                try{if(Integer.parseInt(q.get(key))<0)throw new NumberFormatException();}
                catch(NumberFormatException bad){throw new XrayConfig.InvalidProfile("Некорректная пропускная способность Hysteria2");}
            }
        }
    }
    private static void enumValue(Map<String,String> q,String key,String... allowed) throws XrayConfig.InvalidProfile {
        if(!q.containsKey(key))return;
        for(String option:allowed)if(option.equals(q.get(key)))return;
        throw new XrayConfig.InvalidProfile("Неподдерживаемый параметр TUIC");
    }
    static void requireQuicTls(Map<String,String> q) throws XrayConfig.InvalidProfile {
        if(!"tls".equalsIgnoreCase(q.getOrDefault("security","tls")))
            throw new XrayConfig.InvalidProfile("QUIC требует TLS");
    }
    static void checkSecurityFields(Map<String,String> q,String security,boolean xray) throws XrayConfig.InvalidProfile {
        String kind=security.toLowerCase(Locale.ROOT);
        if(q.containsKey("pin")||(!xray&&(q.containsKey("pcs")||q.containsKey("pinSHA256")||q.containsKey("vcn"))))
            throw new XrayConfig.InvalidProfile("TLS pinning не поддерживается этим ядром");
        if(!kind.equals("tls")&&(q.containsKey("pcs")||q.containsKey("pinSHA256")||q.containsKey("vcn")))
            throw new XrayConfig.InvalidProfile("TLS pinning требует TLS");
        if(!kind.equals("reality")&&(q.containsKey("pbk")||q.containsKey("sid")||q.containsKey("spx")||q.containsKey("pqv")))
            throw new XrayConfig.InvalidProfile("Параметры REALITY требуют REALITY");
    }
}
