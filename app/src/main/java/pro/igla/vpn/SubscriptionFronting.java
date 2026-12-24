package pro.igla.vpn;

import java.net.InetAddress;
import java.util.Locale;
import org.json.JSONObject;

/** A fronting route applies only to an explicitly named subscription origin.
 * The CDN and certificate name must be configured by the operator. */
final class SubscriptionFronting {
    final String cdn,sni,host;
    final int timeoutSeconds;
    SubscriptionFronting(String cdn,String sni,String host,int timeout){
        this.cdn=cdn.trim().toLowerCase(Locale.ROOT);
        this.sni=sni.trim().toLowerCase(Locale.ROOT);
        this.host=host.trim().toLowerCase(Locale.ROOT);
        if(!domain(this.sni)||!domain(this.host)||this.sni.equals(this.host))
            throw new IllegalArgumentException("Укажите разные домены TLS SNI и HTTP Host");
        if(!domain(this.cdn)&&!publicLiteral(this.cdn))
            throw new IllegalArgumentException("Укажите публичный IP или домен CDN");
        if(timeout<15||timeout>90)throw new IllegalArgumentException("Таймаут: 15–90 секунд");
        timeoutSeconds=timeout;
    }
    private static boolean domain(String value){
        return CdnTransport.validDomain(value)&&!value.endsWith(".localhost")&&!value.endsWith(".local")&&!value.endsWith(".internal");
    }
    private static boolean publicLiteral(String value){
        if(!value.matches("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}")&&!value.matches("[0-9a-f:]+:[0-9a-f:]+"))return false;
        try{return Subscription.publicAddress(InetAddress.getByName(value));}catch(Exception invalid){return false;}
    }
    String serialize(){
        try{return new JSONObject().put("cdn",cdn).put("sni",sni).put("host",host).put("timeout",timeoutSeconds).toString();}
        catch(org.json.JSONException invalid){throw new IllegalArgumentException("Неверные параметры Domain Fronting");}
    }
    static SubscriptionFronting parse(String raw){
        try{JSONObject j=new JSONObject(raw);return new SubscriptionFronting(j.getString("cdn"),j.getString("sni"),j.getString("host"),j.getInt("timeout"));}
        catch(Exception invalid){throw new IllegalArgumentException("Неверные параметры Domain Fronting");}
    }
}
