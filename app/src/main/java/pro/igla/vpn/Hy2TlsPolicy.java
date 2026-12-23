package pro.igla.vpn;

import android.content.SharedPreferences;
import java.util.Base64;
import org.json.*;

/** Local, explicit per-profile trust. Never imported from a subscription or exported in a link. */
final class Hy2TlsPolicy {
    static final String DEFAULT="verified", XRAY_PIN="xray-pin", SING_PIN="sing-pin", INSECURE="sing-insecure";
    final String mode,pin;
    private Hy2TlsPolicy(String mode,String pin){this.mode=mode;this.pin=pin;}
    static boolean applies(Profile p){return "hy2".equals(p.protocol)||"hysteria2".equals(p.protocol);}
    static boolean permitsTrustOffer(Profile p){
        if(!applies(p))return false;
        java.util.Map<String,String> values=DpiOptions.serverValues(p);
        for(String key:new String[]{"pin","pinSHA256","pcs","vcn","certificate_public_key_sha256","pinnedPeerCertSha256"})
            if(values.containsKey(key))return false;
        return true;
    }
    static String key(Profile p){return "hy2_tls_v1_"+ProfileList.identity(p);}
    static Hy2TlsPolicy defaults(){return new Hy2TlsPolicy(DEFAULT,"");}
    static Hy2TlsPolicy of(String mode,String pin){
        String value=pin==null?"":pin.trim();
        switch(mode){
            case DEFAULT:case INSECURE:return new Hy2TlsPolicy(mode,"");
            case XRAY_PIN:
                value=value.replace(":","").toLowerCase(java.util.Locale.ROOT);
                if(!value.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Нужен SHA-256 сертификата: 64 шестнадцатеричных символа");
                return new Hy2TlsPolicy(mode,value);
            case SING_PIN:
                try{
                    byte[] decoded=Base64.getDecoder().decode(value);
                    if(decoded.length!=32)throw new IllegalArgumentException();
                    return new Hy2TlsPolicy(mode,Base64.getEncoder().encodeToString(decoded));
                }catch(IllegalArgumentException invalid){throw new IllegalArgumentException("Нужен SHA-256 публичного ключа SPKI в Base64");}
            default:throw new IllegalArgumentException("Неизвестный режим TLS");
        }
    }
    String encode(){return mode+":"+pin;}
    static Hy2TlsPolicy read(SharedPreferences prefs,Profile p){
        if(!applies(p))return defaults();
        try{
            String value=prefs.getString(key(p),DEFAULT+":");
            String[] parts=value.split(":",2);
            return of(parts[0],parts.length>1?parts[1]:"");
        }catch(RuntimeException invalid){return defaults();}
    }
    static Hy2TlsPolicy readStored(ServerDatabase prefs,Profile p){
        if(!applies(p))return defaults();
        try{
            String value=prefs.getString(key(p),DEFAULT+":");
            String[] parts=value.split(":",2);
            return of(parts[0],parts.length>1?parts[1]:"");
        }catch(RuntimeException invalid){return defaults();}
    }
    String notice(Profile profile){
        switch(mode){
            case INSECURE:return "HY2: проверка сертификата отключена с разрешения пользователя только для этого сервера (sing-box)";
            case XRAY_PIN:return "HY2: используется вручную закреплённый SHA-256 сертификата (Xray)";
            case SING_PIN:return "HY2: используется вручную закреплённый SHA-256 публичного ключа (sing-box)";
            default:return TransportCompatibility.requestsInsecureHysteria2(profile)?TransportCompatibility.VERIFIED_HY2_NOTICE:"";
        }
    }
    String apply(String base,boolean xray) throws XrayConfig.InvalidProfile {
        if(DEFAULT.equals(mode))return base;
        if(xray&&!XRAY_PIN.equals(mode))throw new XrayConfig.InvalidProfile("Выбранная доверительная политика HY2 требует sing-box");
        if(!xray&&XRAY_PIN.equals(mode))throw new XrayConfig.InvalidProfile("Закреплённый сертификат HY2 требует Xray");
        try{
            JSONObject root=new JSONObject(base);
            JSONArray out=root.getJSONArray("outbounds");
            JSONObject proxy=null;
            for(int i=0;i<out.length();i++){
                JSONObject item=out.getJSONObject(i);
                if("proxy".equals(item.optString("tag"))){proxy=item;break;}
            }
            if(proxy==null)throw new XrayConfig.InvalidProfile("HY2: исходящий сервер отсутствует");
            if(xray){
                if(!"hysteria".equals(proxy.optString("protocol")))throw new XrayConfig.InvalidProfile("TLS: разрешено только для HY2");
                JSONObject stream=proxy.getJSONObject("streamSettings");
                if(!"tls".equals(stream.optString("security")))throw new XrayConfig.InvalidProfile("HY2 требует TLS");
                JSONObject tls=stream.getJSONObject("tlsSettings");
                if(tls.has("pinnedPeerCertSha256")&&!pin.equalsIgnoreCase(tls.optString("pinnedPeerCertSha256")))
                    throw new XrayConfig.InvalidProfile("HY2: конфликт закреплённых сертификатов");
                tls.put("pinnedPeerCertSha256",pin);
            }else{
                if(!"hysteria2".equals(proxy.optString("type")))throw new XrayConfig.InvalidProfile("TLS: разрешено только для HY2");
                JSONObject tls=proxy.getJSONObject("tls");
                if(!tls.optBoolean("enabled")||tls.has("reality"))throw new XrayConfig.InvalidProfile("HY2 требует TLS");
                if(INSECURE.equals(mode)){
                    if(tls.has("certificate_public_key_sha256"))throw new XrayConfig.InvalidProfile("HY2: нельзя отключить проверку при закреплённом ключе");
                    tls.put("insecure",true);
                }
                else tls.put("insecure",false).put("certificate_public_key_sha256",new JSONArray().put(pin));
            }
            return root.toString();
        }catch(JSONException bad){throw new XrayConfig.InvalidProfile("HY2: не удалось применить выбранную TLS-политику");}
    }
}

