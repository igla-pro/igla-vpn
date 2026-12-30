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

/** Operator-owned authenticated relay; token encrypted at rest, no default service. */
final class RelaySettings {
    static final String DNSTT="dnstt_ssh", DNS="dns_tunnel", API="api_relay", ICMP="icmp_relay", MASQUE="masque_relay", TURN="turn_relay", WEBRTC="webrtc_relay", YANDEX="yandex_s3", VK="vk_s3", SELECTEL="selectel_s3", S3="s3", AUTO="auto";
    private static final String ALIAS="igla_relay_credentials_v1";
    final String mode,endpoint,origin,keyHex;
    final int port;
    final boolean udp;
    // Runtime-only: v2 destination is bound to the selected VPN profile, not a free SOCKS proxy.
    final boolean dynamicVpn;
    RelaySettings(String mode,String endpoint,String origin,String keyHex){this(mode,endpoint,origin,keyHex,443);}
    RelaySettings(String mode,String endpoint,String origin,String keyHex,int port){this(mode,endpoint,origin,keyHex,port,false);}
    RelaySettings(String mode,String endpoint,String origin,String keyHex,int port,boolean udp){this(mode,endpoint,origin,keyHex,port,udp,false);}
    private RelaySettings(String mode,String endpoint,String origin,String keyHex,int port,boolean udp,boolean dynamicVpn){
        this.dynamicVpn=dynamicVpn;
        if(!DNSTT.equals(mode)&&!DNS.equals(mode)&&!API.equals(mode)&&!ICMP.equals(mode)&&!MASQUE.equals(mode)&&!TURN.equals(mode)&&!WEBRTC.equals(mode)&&!CloudRelay.mode(mode))throw new IllegalArgumentException("Неизвестный транспорт relay");
        this.mode=mode;
        this.origin=normalizeHost(origin);
        this.port=port;
        if(udp&&!local()&&!API.equals(mode)&&!ICMP.equals(mode))throw new IllegalArgumentException("Фиксированный UDP-вход доступен только для HTTPS API / ICMP");
        if(DNSTT.equals(mode)&&udp)throw new IllegalArgumentException("DNSTT: только TCP");
        this.udp=udp;
        this.keyHex=keyHex.trim().toLowerCase(Locale.ROOT);
        boolean needsKey=!TURN.equals(mode)||TurnRelayEndpoint.parse(endpoint).custom();
        if((!local()&&!subscriptionAuto()&&(!validHost(this.origin)||port<1||port>65535))||(needsKey&&!this.keyHex.matches("[0-9a-f]{64}"))||(!needsKey&&!this.keyHex.isEmpty()&&!this.keyHex.matches("[0-9a-f]{64}")))
            throw new IllegalArgumentException("Укажите публичный адрес, порт и ключ из 64 hex-символов");
        if(DNSTT.equals(mode)){this.endpoint=DnsttEndpoint.parse(endpoint).encode();}
        else if(DNS.equals(mode)){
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
            TurnRelayEndpoint t=TurnRelayEndpoint.parse(endpoint);
            if(udp&&t.standard())throw new IllegalArgumentException("TURN TCP: UDP трафик не поддерживается");
            this.endpoint=endpoint.trim();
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
    static String label(String mode){return AUTO.equals(mode)?"Авто relay":DNSTT.equals(mode)?"DNSTT + SSH":DNS.equals(mode)?"DNS-туннель":ICMP.equals(mode)?"ICMP relay":MASQUE.equals(mode)?"MASQUE":TURN.equals(mode)?"TURN":WEBRTC.equals(mode)?"WebRTC":S3.equals(mode)?"S3":YANDEX.equals(mode)?"Yandex Cloud S3":VK.equals(mode)?"VK Cloud S3":SELECTEL.equals(mode)?"Selectel S3":API.equals(mode)?"HTTPS API relay":"Выключен";}
    boolean local(){return origin.isEmpty()&&port==0;}
    boolean subscriptionAuto(){return origin.isEmpty()&&port==443&&!udp&&!dynamicVpn;}
    static RelaySettings subscription(String mode,String endpoint,String key){return new RelaySettings(mode,endpoint,"",key,443,false);}
    RelaySettings forSubscriptionTarget(String host){
        if(udp||port!=443)throw new IllegalArgumentException("Неверный профиль relay подписки");
        String normalized=normalizeHost(host);
        if(!validHost(normalized))throw new IllegalArgumentException("Неверный домен подписки");
        if(subscriptionAuto())return new RelaySettings(mode,endpoint,normalized,keyHex,443,false,true);
        if(!origin.equals(normalized))throw new IllegalArgumentException("Relay: домен подписки не совпадает");
        return this;
    }
    RelaySettings forVpnTarget(String host,int port,boolean udpIngress){
        if(port<1||port>65535||!validHost(normalizeHost(host)))throw new IllegalArgumentException("Relay: недопустимый адрес выбранного VPN-сервера");
        if(udpIngress&&(!udp||(!API.equals(mode)&&!ICMP.equals(mode))))throw new IllegalArgumentException("UDP-вход relay не включён или не поддерживается");
        return new RelaySettings(mode,endpoint,host,keyHex,port,udpIngress,true);
    }
    boolean legacyFixedTcpMatches(String host,int targetPort){
        return !local()&&!udp&&!dynamicVpn&&origin.equals(normalizeHost(host))&&port==targetPort;
    }
    static RelaySettings local(String mode,String endpoint,String key){return local(mode,endpoint,key,false);}
    static RelaySettings local(String mode,String endpoint,String key,boolean udp){return new RelaySettings(mode,endpoint,"",key,0,udp);}
    static String localMode(Context c){return localMode(c,null);}
    static String localMode(Context c,String id){return roleMode(c,"whitelist_local",id);}
    private static String storage(Context c,String scope,String suffix,String id){return ProfileCatalog.relayKey(c,scope,suffix,id);}
    static final String[] AUTO_ORDER={MASQUE,WEBRTC,API,TURN,DNS,DNSTT,ICMP,S3,YANDEX,VK,SELECTEL};
    static String autoScope(boolean local,boolean whitelist){return local?"whitelist_local":whitelist?"whitelist":"vpn";}
    static java.util.List<String> autoModes(Context c,boolean local,boolean whitelist){return autoModes(c,local,whitelist,null);}
    static java.util.List<String> autoModes(Context c,boolean local,boolean whitelist,String id){
        String scope=autoScope(local,whitelist);
        String profile=ProfileCatalog.relayProfileId(c,scope,id);
        if(!enabled(c,profile))return new java.util.ArrayList<>();
        if(shared(c,profile)){
            java.util.List<String> result=new java.util.ArrayList<>();
            if(!AUTO.equals(roleMode(c,scope,id)))return result;
            for(String m:sharedOrder(c,profile)){
                SharedRelay cfg=readShared(c,profile,m);
                if(cfg!=null&&(local?cfg.local:cfg.vpn)!=null)result.add(m);
            }
            return result;
        }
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

    // One encrypted endpoint and key per carrier, with independent role
    // capabilities. Existing role-scoped ciphertext is never rewritten.
    static final class SharedRelay {
        final RelaySettings vpn,local;
        SharedRelay(RelaySettings vpn,RelaySettings local){
            if(vpn==null&&local==null)throw new IllegalArgumentException("Выберите применение relay");
            if(vpn!=null&&vpn.dynamicVpn||local!=null&&(!local.local()||local.dynamicVpn))throw new IllegalArgumentException("Неверная роль relay");
            if(vpn!=null&&local!=null&&(!vpn.mode.equals(local.mode)||!vpn.endpoint.equals(local.endpoint)||!vpn.keyHex.equals(local.keyHex)))
                throw new IllegalArgumentException("Адрес и ключ relay должны совпадать");
            this.vpn=vpn;this.local=local;
        }
        RelaySettings base(){return vpn!=null?vpn:local;}
    }
    private static android.content.SharedPreferences prefs(Context c){return c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE);}
    private static String sharedKey(String id,String field){return ProfileCatalog.key(ProfileCatalog.Kind.TRANSPORT,id,"shared_relay_"+field);}
    static boolean enabled(Context c,String id){return prefs(c).getBoolean(sharedKey(id,"enabled_v2"),true);}
    static boolean hasEnabledSetting(Context c,String id){return prefs(c).contains(sharedKey(id,"enabled_v2"));}
    static void writeEnabled(android.content.SharedPreferences.Editor e,String id,boolean enabled){e.putBoolean(sharedKey(id,"enabled_v2"),enabled);}
    static boolean shared(Context c,String id){return prefs(c).contains(sharedKey(id,"mode"));}
    static String sharedMode(Context c,String id){return prefs(c).getString(sharedKey(id,"mode"),"off");}
    static String legacyMode(Context c,String id,String scope){return prefs(c).getString(storage(c,scope,"transport_v1",id),"off");}
    private static String roleMode(Context c,String scope,String id){
        String profile=ProfileCatalog.relayProfileId(c,scope,id);
        if(!enabled(c,profile))return "off";
        return shared(c,profile)?prefs(c).getString(sharedKey(profile,"whitelist_local".equals(scope)?"local_mode":"vpn_mode"),"off"):legacyMode(c,profile,scope);
    }
    static SharedRelay readShared(Context c,String id,String mode){
        try{
            String data=prefs(c).getString(sharedKey(id,mode+"_v1"),null);
            if(data==null)return null;
            String[] parts=data.split("\\.",-1);
            if(parts.length!=2||data.length()>16000)throw new IllegalArgumentException();
            byte[] iv=Base64.getDecoder().decode(parts[0]);if(iv.length!=12)throw new IllegalArgumentException();
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,secret(false),new GCMParameterSpec(128,iv));
            cipher.updateAAD(pref(mode,"shared").getBytes(StandardCharsets.UTF_8));
            JSONObject j=new JSONObject(new String(cipher.doFinal(Base64.getDecoder().decode(parts[1])),StandardCharsets.UTF_8));
            String endpoint=j.getString("endpoint"),key=j.getString("key");
            // Older shared profiles may lack one role. The same authenticated endpoint
            // can attempt v2 for either role, but the server still enforces its policy.
            RelaySettings vpn=j.getBoolean("vpn")?new RelaySettings(mode,endpoint,j.getString("origin"),key,j.getInt("port"),j.getBoolean("vpn_udp")):local(mode,endpoint,key,false);
            RelaySettings local=local(mode,endpoint,key,j.getBoolean("local")&&j.getBoolean("local_udp"));
            return new SharedRelay(vpn,local);
        }catch(Exception invalid){throw new IllegalStateException("Не удалось прочитать общий relay");}
    }
    private static void setSharedMode(android.content.SharedPreferences.Editor e,String id,String mode,boolean vpn,boolean local){
        e.putString(sharedKey(id,"mode"),mode)
            .putString(sharedKey(id,"vpn_mode"),vpn?mode:"off")
            .putString(sharedKey(id,"local_mode"),local?mode:"off");
    }
    private static void writeSharedConfig(android.content.SharedPreferences.Editor e,String id,SharedRelay cfg){
        try{
            RelaySettings base=cfg.base(),v=cfg.vpn,l=cfg.local;
            JSONObject j=new JSONObject().put("endpoint",base.endpoint).put("key",base.keyHex)
                .put("vpn",v!=null).put("local",l!=null).put("origin",v==null?"":v.origin)
                .put("port",v==null?0:v.port).put("vpn_udp",v!=null&&v.udp).put("local_udp",l!=null&&l.udp);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,secret(true));
            cipher.updateAAD(pref(base.mode,"shared").getBytes(StandardCharsets.UTF_8));
            String sealed=Base64.getEncoder().encodeToString(cipher.getIV())+"."+Base64.getEncoder().encodeToString(cipher.doFinal(j.toString().getBytes(StandardCharsets.UTF_8)));
            e.putString(sharedKey(id,base.mode+"_v1"),sealed);
        }catch(Exception unavailable){throw new IllegalStateException("Не удалось сохранить общий relay");}
    }
    static java.util.List<String> sharedOrder(Context c,String id){
        String mode=sharedMode(c,id);
        if(AUTO.equals(mode))return SettingsRepository.orderedModes(sharedAuto(c,id),prefs(c).getString(sharedKey(id,"order"),""),AUTO_ORDER);
        java.util.List<String> order=new java.util.ArrayList<>();
        if(java.util.Arrays.asList(AUTO_ORDER).contains(mode))order.add(mode);
        return order;
    }
    static void saveSharedPlan(Context c,String id,java.util.List<String> order,java.util.Map<String,SharedRelay> configs){
        android.content.SharedPreferences.Editor e=prefs(c).edit();
        writeSharedPlan(c,e,id,order,configs);
        if(!e.commit())throw new IllegalStateException("Не удалось сохранить relay");
    }
    static void writeSharedPlan(Context c,android.content.SharedPreferences.Editor e,String id,java.util.List<String> order,java.util.Map<String,SharedRelay> configs){
        java.util.Set<String> chosen=new java.util.HashSet<>(order);
        if(chosen.size()!=order.size()||!java.util.Arrays.asList(AUTO_ORDER).containsAll(chosen))throw new IllegalArgumentException("Неверный список relay");
        for(String mode:order)if(!configs.containsKey(mode)&&readShared(c,id,mode)==null)throw new IllegalArgumentException("Сначала настройте "+label(mode));
        e.putStringSet(sharedKey(id,"auto"),chosen).putString(sharedKey(id,"order"),String.join(",",order));
        for(String mode:order)if(configs.containsKey(mode))writeSharedConfig(e,id,configs.get(mode));
        String mode=order.isEmpty()?"off":order.size()==1?order.get(0):AUTO;
        setSharedMode(e,id,mode,!order.isEmpty(),!order.isEmpty());
    }
    static void saveShared(Context c,String id,SharedRelay cfg){
        saveSharedPlan(c,id,java.util.Collections.singletonList(cfg.base().mode),java.util.Collections.singletonMap(cfg.base().mode,cfg));
    }
    static void disableShared(Context c,String id){saveSharedPlan(c,id,java.util.Collections.emptyList(),java.util.Collections.emptyMap());}
    static java.util.Set<String> sharedAuto(Context c,String id){
        return new java.util.HashSet<>(prefs(c).getStringSet(sharedKey(id,"auto"),java.util.Collections.emptySet()));
    }
    static void saveSharedAuto(Context c,String id,java.util.Set<String> chosen){
        if(chosen.isEmpty()||!java.util.Arrays.asList(AUTO_ORDER).containsAll(chosen))throw new IllegalArgumentException("Выберите настроенные relay");
        for(String m:chosen)if(readShared(c,id,m)==null)throw new IllegalArgumentException("Сначала настройте "+label(m));
        android.content.SharedPreferences.Editor e=prefs(c).edit().putStringSet(sharedKey(id,"auto"),new java.util.HashSet<>(chosen)).remove(sharedKey(id,"order"));
        setSharedMode(e,id,AUTO,true,true);
        if(!e.commit())throw new IllegalStateException("Не удалось сохранить авто relay");
    }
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
        return roleMode(c,whitelist?"whitelist":"vpn",id);
    }
    static void disableVpn(Context c,boolean whitelist){disableVpn(c,whitelist,null);}
    static void disableVpn(Context c,boolean whitelist,String id){
        if(!c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).edit().putString(storage(c,whitelist?"whitelist":"vpn","transport_v1",id),"off").commit())
            throw new IllegalStateException("Не удалось сохранить транспорт VPN");
    }
    byte[] key(){
        if(keyHex.isEmpty())return new byte[0];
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
    static void writeSubscriptionConfig(Context c,android.content.SharedPreferences.Editor e,RelaySettings settings,String id){
        writeConfig(c,e,settings,"subscription",id,false);
    }
    private static void save(Context c,RelaySettings settings,String scope,String id){
        android.content.SharedPreferences.Editor e=prefs(c).edit();
        writeConfig(c,e,settings,scope,id,true);
        if(!e.commit())throw new IllegalStateException("Не удалось сохранить параметры relay");
    }
    private static void writeConfig(Context c,android.content.SharedPreferences.Editor edit,RelaySettings settings,String scope,String id,boolean select){
        if(settings.udp&&"subscription".equals(scope))throw new IllegalArgumentException("UDP не применяется к подпискам");
        if(settings.subscriptionAuto()&&!"subscription".equals(scope))throw new IllegalArgumentException("Неверный профиль relay");
        if(settings.local()!="whitelist_local".equals(scope))throw new IllegalArgumentException("Неверный профиль relay");
        try{
            String name=pref(settings.mode,scope);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,secret(true));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            String data=new JSONObject().put("endpoint",settings.endpoint).put("origin",settings.origin).put("port",settings.port).put("key",settings.keyHex).put("udp",settings.udp).toString();
            String sealed=Base64.getEncoder().encodeToString(cipher.getIV())+"."+Base64.getEncoder().encodeToString(cipher.doFinal(data.getBytes(StandardCharsets.UTF_8)));
            edit.putString(storage(c,scope,settings.mode+"_v1",id),sealed);
            if(!select)return;
            if(!"subscription".equals(scope))edit.putString(storage(c,scope,"transport_v1",id),settings.mode);
            else {
                String target=id==null?new ProfileCatalog(c).id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.SUBSCRIPTIONS):id;
                edit.putString(ProfileCatalog.key(ProfileCatalog.Kind.TRANSPORT,target,"subscription_transport_v2"),settings.mode)
                    .putBoolean(ProfileCatalog.key(ProfileCatalog.Kind.TRANSPORT,target,"subscription_ech_v1"),false);
            }
        }catch(Exception unavailable){throw new IllegalStateException("Не удалось сохранить параметры relay");}
    }
    static RelaySettings read(Context c,String mode){return readSubscription(c,mode,null);}
    static RelaySettings readSubscription(Context c,String mode,String id){return read(c,mode,"subscription",id);}
    static RelaySettings readVpn(Context c,String mode,boolean whitelist){return readVpn(c,mode,whitelist,null);}
    static RelaySettings readVpn(Context c,String mode,boolean whitelist,String id){return read(c,mode,whitelist?"whitelist":"vpn",id);}
    private static RelaySettings read(Context c,String mode,String scope,String id){
        if(!"subscription".equals(scope)){
            String profile=ProfileCatalog.relayProfileId(c,scope,id);
            if(shared(c,profile)){
                SharedRelay cfg=readShared(c,profile,mode);
                return cfg==null?null:"whitelist_local".equals(scope)?cfg.local:cfg.vpn;
            }
        }
        return readLegacy(c,mode,scope,id);
    }
    static RelaySettings readLegacy(Context c,String mode,String scope,String id){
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

