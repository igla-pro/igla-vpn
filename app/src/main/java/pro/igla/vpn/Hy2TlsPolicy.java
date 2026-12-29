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
    // The automated HY2 retry stays HY2-only. Manual TLS trust also works
    // with the ordinary TLS outbounds supported by the two compilers.
    static boolean supportsTls(Profile p){
        if(p==null||p.isAwg())return false;
        if(!java.util.Arrays.asList("vless","vmess","trojan","hy2","hysteria2","tuic").contains(p.protocol))return false;
        try{
            java.util.Map<String,String> values=DpiOptions.serverValues(p);
            String security=values.get("security");
            if(security==null&&"vmess".equals(p.protocol))security=vmess(p).optString("tls","none");
            if(security==null)security=("trojan".equals(p.protocol)||applies(p)||"tuic".equals(p.protocol))?"tls":"none";
            return "tls".equalsIgnoreCase(security);
        }catch(Exception invalid){return false;}
    }
    private static JSONObject vmess(Profile p)throws JSONException{
        String raw=p.raw.split("[?#]",2)[0].substring(8);
        return new JSONObject(new String(Base64.getDecoder().decode(raw.replace('-','+').replace('_','/')),java.nio.charset.StandardCharsets.UTF_8));
    }
    static boolean sourceHasTrust(Profile p){
        try{
            java.util.Map<String,String> values=DpiOptions.serverValues(p);
            JSONObject vm="vmess".equals(p.protocol)?vmess(p):null;
            for(String key:new String[]{"pin","pinSHA256","pcs","vcn","certificate_public_key_sha256","pinnedPeerCertSha256","verifyPeerCertByName"})
                if(values.containsKey(key)||vm!=null&&vm.has(key))return true;
            return false;
        }catch(Exception invalid){return true;}
    }
    static boolean permitsTrustOffer(Profile p){return applies(p)&&!sourceHasTrust(p);}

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
        if(!supportsTls(p))return defaults();
        try{
            String value=prefs.getString(key(p),DEFAULT+":");
            String[] parts=value.split(":",2);
            return of(parts[0],parts.length>1?parts[1]:"");
        }catch(RuntimeException invalid){return defaults();}
    }
    static Hy2TlsPolicy readStored(ServerDatabase prefs,Profile p){
        if(!supportsTls(p))return defaults();
        try{
            String value=prefs.getString(key(p),DEFAULT+":");
            String[] parts=value.split(":",2);
            return of(parts[0],parts.length>1?parts[1]:"");
        }catch(RuntimeException invalid){return defaults();}
    }
    String notice(Profile profile){
        switch(mode){
            case INSECURE:return "TLS: проверка сертификата отключена с разрешения пользователя только для этого сервера (sing-box)";
            case XRAY_PIN:return "TLS: используется вручную закреплённый SHA-256 сертификата (Xray)";
            case SING_PIN:return "TLS: используется вручную закреплённый SHA-256 публичного ключа (sing-box)";
            default:return TransportCompatibility.requestsInsecureHysteria2(profile)?TransportCompatibility.VERIFIED_HY2_NOTICE:"";
        }
    }
    String apply(String base,boolean xray) throws XrayConfig.InvalidProfile {
        if(DEFAULT.equals(mode))return base;
        if(xray&&!XRAY_PIN.equals(mode))throw new XrayConfig.InvalidProfile("Выбранная TLS-политика требует sing-box");
        if(!xray&&XRAY_PIN.equals(mode))throw new XrayConfig.InvalidProfile("Закреплённый сертификат требует Xray");
        try{
            JSONObject root=new JSONObject(base);
            JSONArray out=root.getJSONArray("outbounds");
            JSONObject proxy=null;
            for(int i=0;i<out.length();i++){
                JSONObject item=out.getJSONObject(i);
                if("proxy".equals(item.optString("tag"))){proxy=item;break;}
            }
            if(proxy==null)throw new XrayConfig.InvalidProfile("TLS: исходящий сервер отсутствует");
            if(xray){
                if(!java.util.Arrays.asList("vless","vmess","trojan","hysteria").contains(proxy.optString("protocol")))throw new XrayConfig.InvalidProfile("TLS: исходящий протокол не поддерживает эту политику");
                JSONObject stream=proxy.getJSONObject("streamSettings");
                if(!"tls".equals(stream.optString("security")))throw new XrayConfig.InvalidProfile("Требуется обычный TLS");
                JSONObject tls=stream.getJSONObject("tlsSettings");
                if(tls.has("pinnedPeerCertSha256")&&!pin.equalsIgnoreCase(tls.optString("pinnedPeerCertSha256")))
                    throw new XrayConfig.InvalidProfile("TLS: конфликт закреплённых сертификатов");
                tls.put("pinnedPeerCertSha256",pin);
            }else{
                if(!java.util.Arrays.asList("vless","vmess","trojan","hysteria2","tuic").contains(proxy.optString("type")))throw new XrayConfig.InvalidProfile("TLS: исходящий протокол не поддерживает эту политику");
                JSONObject tls=proxy.getJSONObject("tls");
                if(!tls.optBoolean("enabled")||tls.has("reality"))throw new XrayConfig.InvalidProfile("Требуется обычный TLS");
                if(INSECURE.equals(mode)){
                    if(tls.has("certificate_public_key_sha256"))throw new XrayConfig.InvalidProfile("TLS: нельзя отключить проверку при закреплённом ключе");
                    tls.put("insecure",true);
                }
                else {
                    if(tls.has("certificate_public_key_sha256")){
                        JSONArray previous=tls.optJSONArray("certificate_public_key_sha256");
                        if(previous==null||previous.length()!=1||!pin.equals(previous.optString(0)))
                            throw new XrayConfig.InvalidProfile("TLS: конфликт закреплённых ключей");
                    }
                    tls.put("insecure",false).put("certificate_public_key_sha256",new JSONArray().put(pin));
                }
            }
            return root.toString();
        }catch(JSONException bad){throw new XrayConfig.InvalidProfile("TLS: не удалось применить выбранную политику");}
    }
}

