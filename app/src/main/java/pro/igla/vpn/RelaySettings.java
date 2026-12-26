package pro.igla.vpn;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Base64;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;

/** Operator-owned fixed upstream relay; token encrypted at rest, no default service. */
final class RelaySettings {
    static final String DNS="dns_tunnel", API="api_relay", ICMP="icmp_relay", MASQUE="masque_relay", TURN="turn_relay", WEBRTC="webrtc_relay", YANDEX="yandex_s3", VK="vk_s3", SELECTEL="selectel_s3", AUTO="auto";
    private static final String ALIAS="igla_relay_credentials_v1";
    final String mode,endpoint,origin,keyHex;
    final int port;
    final boolean udp;
    RelaySettings(String mode,String endpoint,String origin,String keyHex){this(mode,endpoint,origin,keyHex,443);}
    RelaySettings(String mode,String endpoint,String origin,String keyHex,int port){this(mode,endpoint,origin,keyHex,port,false);}
    RelaySettings(String mode,String endpoint,String origin,String keyHex,int port,boolean udp){
        if(!DNS.equals(mode)&&!API.equals(mode)&&!ICMP.equals(mode)&&!MASQUE.equals(mode)&&!TURN.equals(mode)&&!WEBRTC.equals(mode)&&!CloudRelay.mode(mode))throw new IllegalArgumentException("Неизвестный транспорт relay");
        this.mode=mode;
        this.origin=normalizeHost(origin);
        this.port=port;
        if(udp&&!local()&&!API.equals(mode)&&!ICMP.equals(mode))throw new IllegalArgumentException("Фиксированный UDP-вход доступен только для HTTPS API / ICMP");
        this.udp=udp;
        this.keyHex=keyHex.trim().toLowerCase(Locale.ROOT);
        if((!local()&&(!validHost(this.origin)||port<1||port>65535))||!this.keyHex.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Укажите публичный адрес, порт и ключ из 64 hex-символов");
        if(DNS.equals(mode)){
            this.endpoint=endpoint.trim().toLowerCase(Locale.ROOT).replaceFirst("\\.$","");
            if(this.endpoint.length()>64||!CdnTransport.validDomain(this.endpoint))
                throw new IllegalArgumentException("Укажите делегированный DNS-домен до 64 символов");
        }else if(ICMP.equals(mode)){
            String ip=endpoint.trim();
            if(!ip.matches("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}"))throw new IllegalArgumentException("Укажите публичный IPv4 ICMP relay");
            try{
                java.net.InetAddress a=java.net.InetAddress.getByName(ip);
                if(!(a instanceof java.net.Inet4Address)||!Subscription.publicAddress(a))throw new IllegalArgumentException();
            }catch(Exception invalid){throw new IllegalArgumentException("Укажите публичный IPv4 ICMP relay");}
            this.endpoint=ip;
        }else if(CloudRelay.mode(mode)){
            CloudRelay.parse(mode,endpoint);this.endpoint=endpoint.trim();
        }else if(WEBRTC.equals(mode)){
            try{URL u=Subscription.validateUrl(endpoint.trim());if(!"/v1/webrtc".equals(u.getPath())||u.getQuery()!=null)throw new IllegalArgumentException();this.endpoint=u.toExternalForm();}
            catch(Exception invalid){throw new IllegalArgumentException("Укажите HTTPS URL вида https://host/v1/webrtc");}
        }else if(TURN.equals(mode)){
            TurnRelayEndpoint.parse(endpoint);this.endpoint=endpoint.trim();
        }else if(MASQUE.equals(mode)){
            try{
                URL u=Subscription.validateUrl(endpoint.trim());
                String path=u.getPath();
                if(u.getQuery()!=null||!path.matches("/\\.well-known/masque/udp/127\\.0\\.0\\.1/[1-9][0-9]{0,4}/"))throw new IllegalArgumentException();
                String[] parts=path.split("/");
                if(Integer.parseInt(parts[parts.length-1])>65535)throw new IllegalArgumentException();
                this.endpoint=u.toExternalForm();
            }catch(Exception invalid){throw new IllegalArgumentException("Укажите HTTPS URL MASQUE с фиксированным loopback UDP-портом");}
        }else{
            try{
                URL u=Subscription.validateUrl(endpoint.trim());
                if(!"/v1/relay".equals(u.getPath())||u.getQuery()!=null)throw new IllegalArgumentException();
                this.endpoint=u.toExternalForm();
            }catch(Exception invalid){throw new IllegalArgumentException("Укажите HTTPS API вида https://host/v1/relay");}
        }
    }
    static String label(String mode){return AUTO.equals(mode)?"Авто relay":DNS.equals(mode)?"DNS-туннель":ICMP.equals(mode)?"ICMP relay":MASQUE.equals(mode)?"MASQUE":TURN.equals(mode)?"TURN":WEBRTC.equals(mode)?"WebRTC":YANDEX.equals(mode)?"Yandex Cloud S3":VK.equals(mode)?"VK Cloud S3":SELECTEL.equals(mode)?"Selectel S3":API.equals(mode)?"HTTPS API relay":"Выключен";}
    boolean local(){return origin.isEmpty()&&port==0;}
    static RelaySettings local(String mode,String endpoint,String key){return local(mode,endpoint,key,false);}
    static RelaySettings local(String mode,String endpoint,String key,boolean udp){return new RelaySettings(mode,endpoint,"",key,0,udp);}
    static String localMode(Context c){return localMode(c,null);}
    static String localMode(Context c,String id){return c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).getString(storage(c,"whitelist_local","transport_v1",id),"off");}
    private static String storage(Context c,String scope,String suffix,String id){return ProfileCatalog.relayKey(c,scope,suffix,id);}
    static final String[] AUTO_ORDER={MASQUE,WEBRTC,API,TURN,DNS,ICMP,YANDEX,VK,SELECTEL};
    static String autoScope(boolean local,boolean whitelist){return local?"whitelist_local":whitelist?"whitelist":"vpn";}
    static java.util.List<String> autoModes(Context c,boolean local,boolean whitelist){return autoModes(c,local,whitelist,null);}
    static java.util.List<String> autoModes(Context c,boolean local,boolean whitelist,String id){
        String scope=autoScope(local,whitelist);
        java.util.Set<String> chosen=c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE)
            .getStringSet(storage(c,scope,"auto_v1",id),java.util.Collections.emptySet());
        java.util.List<String> result=new java.util.ArrayList<>();
        for(String m:AUTO_ORDER)if(chosen.contains(m))result.add(m);
        return result;
    }
    static void saveAuto(Context c,boolean local,boolean whitelist,java.util.Set<String> modes){saveAuto(c,local,whitelist,modes,null);}
    static void saveAuto(Context c,boolean local,boolean whitelist,java.util.Set<String> modes,String id){
        if(modes.isEmpty()||!java.util.Arrays.asList(AUTO_ORDER).containsAll(modes))throw new IllegalArgumentException("Выберите настроенные транспорты");
        for(String m:modes)if((local?readLocal(c,m,id):readVpn(c,m,whitelist,id))==null)throw new IllegalArgumentException("Сначала настройте "+label(m));
        String scope=autoScope(local,whitelist);
        if(!c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).edit()
            .putStringSet(storage(c,scope,"auto_v1",id),new java.util.HashSet<>(modes)).putString(storage(c,scope,"transport_v1",id),AUTO).commit())
            throw new IllegalStateException("Не удалось сохранить автоматический relay");
    }
    static void disableLocal(Context c){disableLocal(c,null);}
    static void disableLocal(Context c,String id){
        if(!c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).edit().putString(storage(c,"whitelist_local","transport_v1",id),"off").commit())
            throw new IllegalStateException("Не удалось сохранить локальный relay");
    }
    static void saveLocal(Context c,RelaySettings cfg){saveLocal(c,cfg,null);}
    static void saveLocal(Context c,RelaySettings cfg,String id){
        if(!cfg.local())throw new IllegalArgumentException("Требуется локальный relay");
        save(c,cfg,"whitelist_local",id);
    }
    static RelaySettings readLocal(Context c,String mode){return readLocal(c,mode,null);}
    static RelaySettings readLocal(Context c,String mode,String id){RelaySettings cfg=read(c,mode,"whitelist_local",id);if(cfg!=null&&!cfg.local())throw new IllegalStateException("Неверный локальный relay");return cfg;}
    static String normalizeHost(String input){
        String host=input.trim().toLowerCase(Locale.ROOT);
        if(host.startsWith("[")&&host.endsWith("]"))host=host.substring(1,host.length()-1);
        if(host.endsWith("."))host=host.substring(0,host.length()-1);
        if(host.indexOf(':')>=0&&host.matches("[0-9a-f:]+"))try{return java.net.InetAddress.getByName(host).getHostAddress();}catch(Exception ignored){}
        return host;
    }
    private static boolean validHost(String host){
        if(CdnTransport.validDomain(host))return !host.endsWith(".local")&&!host.endsWith(".localhost")&&!host.endsWith(".internal");
        if(!host.matches("[0-9]+(\\.[0-9]+){3}")&&!host.matches("[0-9a-f:]+:[0-9a-f:]+"))return false;
        try{return Subscription.publicAddress(java.net.InetAddress.getByName(host));}catch(Exception invalid){return false;}
    }
    static String vpnMode(Context c){return vpnMode(c,false);}
    static String vpnMode(Context c,boolean whitelist){return vpnMode(c,whitelist,null);}
    static String vpnMode(Context c,boolean whitelist,String id){
        return c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).getString(storage(c,whitelist?"whitelist":"vpn","transport_v1",id),"off");
    }
    static void disableVpn(Context c,boolean whitelist){disableVpn(c,whitelist,null);}
    static void disableVpn(Context c,boolean whitelist,String id){
        if(!c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).edit().putString(storage(c,whitelist?"whitelist":"vpn","transport_v1",id),"off").commit())
            throw new IllegalStateException("Не удалось сохранить транспорт VPN");
    }
    byte[] key(){
        byte[] key=new byte[32];for(int i=0;i<key.length;i++)key[i]=(byte)Integer.parseInt(keyHex.substring(i*2,i*2+2),16);
        return key;
    }
    private static synchronized SecretKey secret(boolean create)throws Exception{
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        if(ks.containsAlias(ALIAS))return (SecretKey)ks.getKey(ALIAS,null);
        if(!create)throw new java.security.GeneralSecurityException("Relay key missing");
        KeyGenerator g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());
        return g.generateKey();
    }
    private static String pref(String mode,String scope){return scope+"_relay_"+mode+"_v1";}
    static void save(Context c,RelaySettings settings){saveForSubscription(c,settings,null);}
    static void saveForSubscription(Context c,RelaySettings settings,String id){save(c,settings,"subscription",id);}
    static void saveVpn(Context c,RelaySettings settings,boolean whitelist){saveVpn(c,settings,whitelist,null);}
    static void saveVpn(Context c,RelaySettings settings,boolean whitelist,String id){save(c,settings,whitelist?"whitelist":"vpn",id);}
    private static void save(Context c,RelaySettings settings,String scope,String id){
        if(settings.udp&&"subscription".equals(scope))throw new IllegalArgumentException("UDP не применяется к подпискам");
        if(settings.local()!="whitelist_local".equals(scope))throw new IllegalArgumentException("Неверный профиль relay");
        try{
            String name=pref(settings.mode,scope);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,secret(true));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            String data=new JSONObject().put("endpoint",settings.endpoint).put("origin",settings.origin).put("port",settings.port).put("key",settings.keyHex).put("udp",settings.udp).toString();
            String sealed=Base64.getEncoder().encodeToString(cipher.getIV())+"."+Base64.getEncoder().encodeToString(cipher.doFinal(data.getBytes(StandardCharsets.UTF_8)));
            android.content.SharedPreferences.Editor edit=c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).edit().putString(storage(c,scope,settings.mode+"_v1",id),sealed);
            if(!"subscription".equals(scope))edit.putString(storage(c,scope,"transport_v1",id),settings.mode);
            else {
                String target=id==null?new ProfileCatalog(c).id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.SUBSCRIPTIONS):id;
                edit.putString(ProfileCatalog.key(ProfileCatalog.Kind.TRANSPORT,target,"subscription_transport_v2"),settings.mode)
                    .putBoolean(ProfileCatalog.key(ProfileCatalog.Kind.TRANSPORT,target,"subscription_ech_v1"),false);
            }
            if(!edit.commit())throw new IllegalStateException();
        }catch(Exception unavailable){throw new IllegalStateException("Не удалось сохранить параметры relay");}
    }
    static RelaySettings read(Context c,String mode){return readSubscription(c,mode,null);}
    static RelaySettings readSubscription(Context c,String mode,String id){return read(c,mode,"subscription",id);}
    static RelaySettings readVpn(Context c,String mode,boolean whitelist){return readVpn(c,mode,whitelist,null);}
    static RelaySettings readVpn(Context c,String mode,boolean whitelist,String id){return read(c,mode,whitelist?"whitelist":"vpn",id);}
    private static RelaySettings read(Context c,String mode,String scope,String id){
        try{
            String name=pref(mode,scope);
            String data=c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).getString(storage(c,scope,mode+"_v1",id),null);
            if(data==null)return null;
            String[] p=data.split("\\.",-1);
            if(p.length!=2||data.length()>16000)throw new IllegalArgumentException();
            byte[] iv=Base64.getDecoder().decode(p[0]);if(iv.length!=12)throw new IllegalArgumentException();
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,secret(false),new GCMParameterSpec(128,iv));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            JSONObject j=new JSONObject(new String(cipher.doFinal(Base64.getDecoder().decode(p[1])),StandardCharsets.UTF_8));
            return new RelaySettings(mode,j.getString("endpoint"),j.getString("origin"),j.getString("key"),j.optInt("port",443),j.optBoolean("udp",false));
        }catch(Exception invalid){throw new IllegalStateException("Не удалось прочитать параметры relay");}
    }
}
