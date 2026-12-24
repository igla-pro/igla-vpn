package pro.igla.vpn;

import java.util.Arrays;
import java.util.Locale;
import java.util.Map;

/** Explicit per-profile CDN transport options. No implicit endpoint changes,
 * certificate bypass, or fallback to a different HTTP version. */
final class CdnTransport {
    private CdnTransport(){}
    static boolean httpTransport(String type){
        return Arrays.asList("ws","websocket","httpupgrade","xhttp","splithttp","http","h2").contains(type);
    }
    static boolean validDomain(String value){
        if(value==null||value.length()>253||!value.contains(".")||value.matches("[0-9.]+"))return false;
        for(String part:value.split("\\.",-1))
            if(!part.matches("(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))return false;
        return true;
    }
    static void apply(Map<String,String> q,String security,String type,boolean xray)throws XrayConfig.InvalidProfile{
        String mode=q.getOrDefault("cdnMode","");
        String version=q.getOrDefault("cdnHttp","");
        if(mode.isEmpty()&&version.isEmpty())return;
        if(!"tls".equalsIgnoreCase(security))throw new XrayConfig.InvalidProfile("CDN: требуется TLS");
        type=type.toLowerCase(Locale.ROOT);
        if(!mode.isEmpty()){
            if(!"fronting".equals(mode)||!httpTransport(type))
                throw new XrayConfig.InvalidProfile("CDN: несовместимый транспорт Domain Fronting");
            String host=q.get("host"),sni=q.get("sni");
            if(!validDomain(host)||!validDomain(sni)||host.equalsIgnoreCase(sni))
                throw new XrayConfig.InvalidProfile("Domain Fronting: требуются разные домены Host и SNI");
        }
        if(!version.isEmpty()){
            boolean xhttp=xray&&Arrays.asList("xhttp","splithttp").contains(type);
            boolean singHttp=!xray&&Arrays.asList("http","h2").contains(type);
            if("h2".equals(version)){
                if(!xhttp&&!singHttp)throw new XrayConfig.InvalidProfile("HTTP/2: требуется Xray XHTTP или sing-box HTTP");
            }else if("h3".equals(version)){
                if(!xhttp)throw new XrayConfig.InvalidProfile("HTTP/3: требуется Xray XHTTP");
                if(DpiOptions.hasFragment(q)||DpiOptions.hasNoise(q)||q.containsKey("fm")||q.containsKey("ech")||q.containsKey("tlsFragment")||q.containsKey("tlsRecordFragment"))
                    throw new XrayConfig.InvalidProfile("HTTP/3: сочетание с масками, фрагментацией или ECH пока не подтверждено");
            }else throw new XrayConfig.InvalidProfile("CDN: неизвестная версия HTTP");
            // An explicit per-profile choice takes precedence over imported ALPN.
            q.put("alpn",version);
        }
    }
}
