package pro.igla.vpn;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.json.JSONObject;

/** Portable relay record. Credentials are included only in the private raw profile,
 * just like other imported server links; never use the raw URI as a display label. */
final class RelayNode {
    static Profile create(RelaySettings cfg,String name){
        try{
            String payload=new JSONObject().put("endpoint",cfg.endpoint).put("key",cfg.keyHex).put("udp",cfg.udp).toString();
            String data=Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8));
            return Profile.parse("igla-relay://"+cfg.mode+"/"+data+"#"+new URI(null,null,name).getRawFragment());
        }catch(Exception invalid){throw new IllegalArgumentException("Некорректные параметры relay");}
    }
    static RelaySettings decode(String raw){
        try{
            URI u=URI.create(raw);
            String mode=u.getRawAuthority(),path=u.getPath();
            if(mode==null||!mode.matches("[a-z0-9_]+")||path==null||!path.matches("/[A-Za-z0-9_-]{1,22000}")||u.getRawQuery()!=null||u.getUserInfo()!=null||u.getPort()!=-1)
                throw new IllegalArgumentException();
            JSONObject json=new JSONObject(new String(Base64.getUrlDecoder().decode(path.substring(1)),StandardCharsets.UTF_8));
            return RelaySettings.local(mode,json.getString("endpoint"),json.getString("key"),json.optBoolean("udp"));
        }catch(Exception invalid){throw new IllegalArgumentException("Некорректный профиль relay");}
    }
    /** Resolve a stored node to the existing carrier, without persisting a duplicate preset. */
    static RelaySettings chainSettings(Profile p){
        if("igla-relay".equals(p.protocol))return decode(p.raw);
        if(!"turn".equals(p.protocol))throw new IllegalArgumentException("Relay: TURN TLS не поддерживается");
        URI u=URI.create(p.raw);
        String query=u.getQuery();
        if(!"transport=tcp".equals(query)&&!"mode=tcp".equals(query)&&!"mode=auto".equals(query))
            throw new IllegalArgumentException("TURN: для цепочки требуется явный TCP-режим");
        if(u.getRawUserInfo()==null||u.getHost()==null)
            throw new IllegalArgumentException("TURN: нужны логин и пароль");
        String endpoint="turn://"+u.getRawUserInfo()+"@"+u.getHost()+":"+(u.getPort()>0?u.getPort():3478)+"?mode=tcp";
        return RelaySettings.local(RelaySettings.TURN,endpoint,"",false);
    }
    static boolean chainSupported(Profile p){
        try{chainSettings(p);return true;}catch(RuntimeException invalid){return false;}
    }
    static String endpoint(Profile p){
        try{
            if("turn".equals(p.protocol)||"turns".equals(p.protocol)){URI u=URI.create(p.raw);return u.getHost()+":"+(u.getPort()>0?u.getPort():"turns".equals(p.protocol)?5349:3478);}
            RelaySettings r=decode(p.raw);
            if(RelaySettings.DNS.equals(r.mode)||RelaySettings.ICMP.equals(r.mode))return r.endpoint;
            if(RelaySettings.DNSTT.equals(r.mode))return DnsttEndpoint.parse(r.endpoint).zone;
            if(RelaySettings.TURN.equals(r.mode))return TurnRelayEndpoint.parse(r.endpoint).server;
            URI u=URI.create(r.endpoint);return u.getHost()==null?RelaySettings.label(r.mode):u.getHost();
        }catch(Exception bad){return "Relay";}
    }
    static String label(Profile p){return "turn".equals(p.protocol)?"TURN":"turns".equals(p.protocol)?"TURN TLS":RelaySettings.label(decode(p.raw).mode);}
}
