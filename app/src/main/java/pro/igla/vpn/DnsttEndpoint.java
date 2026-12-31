package pro.igla.vpn;

import android.net.InetAddresses;
import org.json.JSONObject;
import java.util.Locale;

/** Stored inside the existing encrypted relay configuration, never logged. */
final class DnsttEndpoint {
    enum Transport { AUTO, UDP, DOH, DOT }
    final String zone,resolver,user,password,fingerprint;
    final Transport transport;
    DnsttEndpoint(String zone,String resolver,String user,String password,String fingerprint){
        this(zone,resolver,user,password,fingerprint,Transport.AUTO);
    }
    DnsttEndpoint(String zone,String resolver,String user,String password,String fingerprint,Transport transport){
        this.transport=java.util.Objects.requireNonNull(transport);
        this.zone=zone.trim().toLowerCase(Locale.ROOT).replaceFirst("\\.$","");
        this.resolver=resolver.trim();
        this.user=user.trim();
        this.password=password;
        this.fingerprint=fingerprint.trim();
        if(this.zone.length()>64||!CdnTransport.validDomain(this.zone)||this.user.isEmpty()||this.user.length()>128||
            password.isEmpty()||password.length()>4096||!this.fingerprint.matches("SHA256:[A-Za-z0-9+/]{43}"))
            throw new IllegalArgumentException("DNSTT: проверьте DNS-зону, SSH логин, пароль и отпечаток SHA256");
        if(!this.resolver.isEmpty()){
            try{InetAddresses.parseNumericAddress(this.resolver);}
            catch(IllegalArgumentException e){throw new IllegalArgumentException("DNSTT: DNS resolver должен быть IP-адресом");}
        }
    }
    String encode(){
        try{return new JSONObject().put("zone",zone).put("resolver",resolver).put("user",user).put("password",password).put("fingerprint",fingerprint).put("transport",transport.name()).toString();}
        catch(Exception e){throw new IllegalArgumentException("DNSTT: неверные параметры");}
    }
    static DnsttEndpoint parse(String value){
        try{JSONObject j=new JSONObject(value);return new DnsttEndpoint(j.getString("zone"),j.optString("resolver"),j.getString("user"),j.getString("password"),j.getString("fingerprint"),Transport.valueOf(j.optString("transport",Transport.AUTO.name())));}
        catch(Exception e){throw new IllegalArgumentException("DNSTT: неверные параметры SSH");}
    }
}
