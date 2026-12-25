package pro.igla.vpn;
import android.content.Context;
final class SettingsRepository {
    private final android.content.SharedPreferences prefs;
    private final Context context;
    enum Scope { VPN, BYEDPI, WHITELIST }
    private final Scope scope;
    private final String connectionKey,dnsKey;
    SettingsRepository(Context context) {
        this(context,ConnectionMode.whitelistEnabled(context)?Scope.WHITELIST:ConnectionMode.explicitByeDpiEnabled(context)?Scope.BYEDPI:Scope.VPN);
    }
    SettingsRepository(Context context,boolean whitelist) {this(context,whitelist?Scope.WHITELIST:Scope.VPN);}
    SettingsRepository(Context context,Scope scope) {
        this.context=context.getApplicationContext();this.scope=scope;
        prefs=context.getSharedPreferences("igla_settings",Context.MODE_PRIVATE);
        String prefix=scope==Scope.WHITELIST?"whitelist_":scope==Scope.BYEDPI?"byedpi_":"";
        connectionKey=prefix+"connection_v1";dnsKey=prefix+"dns_v1";
    }
    private String profileValue(String key,String base){
        return prefs.getString(key,scope!=Scope.VPN?prefs.getString(base,null):null);
    }
    // Search preferences are shared by batch and isolated server checks, not by mode.
    boolean scanUseVpnDns(){return prefs.getBoolean("scan_use_vpn_dns_v1",true);}
    boolean scanUseVpnTransport(){return prefs.getBoolean("scan_use_vpn_transport_v1",true);}
    void saveScanSettings(boolean dns,boolean transport){
        if(!prefs.edit().putBoolean("scan_use_vpn_dns_v1",dns)
            .putBoolean("scan_use_vpn_transport_v1",transport).commit())
            throw new IllegalStateException("Не удалось сохранить настройки поиска");
    }
    String scanSettingsSignature(){
        StringBuilder value=new StringBuilder().append(scanUseVpnDns()).append(':').append(scanUseVpnTransport());
        // Hash the saved values (including encrypted carrier configuration) rather
        // than persist or log credentials. DNS/transport defaults are versioned
        // independently by ScanCheckpoint's build number.
        if(scanUseVpnDns())value.append(':').append(prefs.getString("dns_v1","")).append(':').append(prefs.contains("connection_v1"));
        if(scanUseVpnTransport()){
            String relay=RelaySettings.vpnMode(context,false);
            value.append(':').append(prefs.getString("connection_v1","")).append(':')
                .append(prefs.contains("dns_v1")).append(':').append(prefs.getString("chain_v1","")).append(':').append(relay);
            java.util.List<String> modes=RelaySettings.AUTO.equals(relay)?RelaySettings.autoModes(context,false,false):java.util.Collections.singletonList(relay);
            for(String mode:modes)value.append(':').append(mode).append(':').append(prefs.getString("vpn_relay_"+mode+"_v1",""));
        }
        return SubscriptionMetadata.hash(value.toString());
    }
    /** Snapshot inherited defaults once; later edits of VPN do not affect the saved profile. */
    void initializeModeProfile(){
        if(scope==Scope.VPN||prefs.contains(connectionKey)&&prefs.contains(dnsKey))return;
        // Keep the independent ByeDPI TUN's dual-stack default when there was no prior transport setting.
        ConnectionSettings c=scope==Scope.BYEDPI?
            connectionForPureByeDpi():connection();
        DnsSettings d=dns();c.validateDns(d);
        try{
            if(!prefs.edit().putString(connectionKey,c.serialize()).putString(dnsKey,d.serialize()).commit())
                throw new IllegalStateException("Не удалось сохранить профиль режима");
        }catch(org.json.JSONException invalid){throw new IllegalArgumentException("Некорректные настройки режима",invalid);}
    }
    private void validateLocalRouting(RoutingSettings.Mode mode){
        if(ConnectionMode.whitelistEnabled(context)&&ConnectionMode.whitelistLocal(context)&&!RoutingPresetEditor.editable(mode))
            throw new IllegalArgumentException("Для локального режима Белые списки нужен пользовательский или страновой пресет");
    }
    String subscriptionEchDoh(){
        String saved=prefs.getString("subscription_ech_doh_v1",null);
        return saved==null?new SettingsRepository(context,false).connection().echDoh:EchOptions.resolver(saved);
    }
    void saveSubscriptionEchDoh(String value){
        if(!prefs.edit().putString("subscription_ech_doh_v1",EchOptions.resolver(value)).commit())
            throw new IllegalStateException("Не удалось сохранить DNS подписок");
    }
    // 0.9.9.45 enables one automatic measurement after verified connection.
    // The new key resets the former default-off choice once; users can opt out.
    boolean autoMeasureSpeed(){return prefs.getBoolean("auto_measure_speed_v2",true);}
    void saveAutoMeasureSpeed(boolean enabled){prefs.edit().putBoolean("auto_measure_speed_v2",enabled).apply();}
    String subscriptionMode(){
        String mode=prefs.getString("subscription_transport_v2",prefs.getBoolean("subscription_ech_v1",false)?"ech":"https");
        if(!"https".equals(mode)&&!"ech".equals(mode)&&!"fronting".equals(mode)&&!"byedpi".equals(mode)&&!"http3".equals(mode)&&!"http3_ech".equals(mode)&&!"auto_ech".equals(mode)&&!"auto_transport".equals(mode)&&!"ech_fragment".equals(mode)&&!"ech_byedpi".equals(mode)&&!"fronting_byedpi".equals(mode)&&!RelaySettings.DNS.equals(mode)&&!RelaySettings.API.equals(mode)&&!RelaySettings.ICMP.equals(mode)&&!RelaySettings.MASQUE.equals(mode)&&!RelaySettings.TURN.equals(mode)&&!RelaySettings.WEBRTC.equals(mode)&&!CloudRelay.mode(mode))throw new IllegalArgumentException("Неверный режим загрузки подписок");
        return mode;
    }
    // Priority is stable across loads; ordinary HTTPS is always an explicit opt-in.
    static final String[] AUTO_SUBSCRIPTION_MODES={"http3_ech","ech","ech_fragment","ech_byedpi","fronting","fronting_byedpi",RelaySettings.MASQUE,RelaySettings.WEBRTC,RelaySettings.TURN,RelaySettings.API,RelaySettings.DNS,RelaySettings.ICMP,RelaySettings.YANDEX,RelaySettings.VK,RelaySettings.SELECTEL,"byedpi","http3","https"};
    static final String[] AUTO_SUBSCRIPTION_LABELS={"HTTP/3 + ECH","CDN + ECH","ECH + TLS Fragment","ECH + ByeDPI","Domain Fronting","Domain Fronting + ByeDPI","MASQUE","WebRTC","TURN","HTTPS API relay","DNS-туннель","ICMP relay","Yandex Cloud S3","VK Cloud S3","Selectel S3","HTTPS + ByeDPI","HTTP/3 без ECH","Обычный HTTPS"};
    java.util.List<String> subscriptionAutoModes(){
        java.util.Set<String> allowed=prefs.getStringSet("subscription_auto_modes_v1",new java.util.HashSet<>(java.util.Arrays.asList("http3_ech","ech")));
        java.util.List<String> order=new java.util.ArrayList<>();
        for(String mode:AUTO_SUBSCRIPTION_MODES)if(allowed.contains(mode))order.add(mode);
        return order;
    }
    void saveSubscriptionAutoModes(java.util.Set<String> modes){
        java.util.Set<String> copy=new java.util.HashSet<>(modes);
        if(copy.isEmpty()||!java.util.Arrays.asList(AUTO_SUBSCRIPTION_MODES).containsAll(copy))
            throw new IllegalArgumentException("Выберите хотя бы один транспорт");
        if(!prefs.edit().putStringSet("subscription_auto_modes_v1",copy).putString("subscription_transport_v2","auto_transport")
            .putBoolean("subscription_ech_v1",false).commit())throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionByeDpi(){
        if(!prefs.edit().putString("subscription_transport_v2","byedpi").putBoolean("subscription_ech_v1",false).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    boolean subscriptionEch(){return "ech".equals(subscriptionMode())||"ech_byedpi".equals(subscriptionMode())||"auto_ech".equals(subscriptionMode())||"ech_fragment".equals(subscriptionMode())||"http3_ech".equals(subscriptionMode());}
    void saveSubscriptionEchFragment(){
        if(!prefs.edit().putString("subscription_transport_v2","ech_fragment").putBoolean("subscription_ech_v1",true).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionAutoEch(){
        if(!prefs.edit().putString("subscription_transport_v2","auto_ech").putBoolean("subscription_ech_v1",true).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionHttp3Ech(){
        if(!prefs.edit().putString("subscription_transport_v2","http3_ech").putBoolean("subscription_ech_v1",true).commit())throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionHttp3(){
        if(!prefs.edit().putString("subscription_transport_v2","http3").putBoolean("subscription_ech_v1",false).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionEchByeDpi(){
        if(!prefs.edit().putString("subscription_transport_v2","ech_byedpi").putBoolean("subscription_ech_v1",true).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionEch(boolean enabled){
        if(!prefs.edit().putString("subscription_transport_v2",enabled?"ech":"https").putBoolean("subscription_ech_v1",enabled).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    SubscriptionFronting subscriptionFronting(){
        String value=prefs.getString("subscription_fronting_v1",null);
        return value==null?null:SubscriptionFronting.parse(value);
    }
    void saveSubscriptionFronting(SubscriptionFronting value){saveSubscriptionFronting(value,false);}
    void saveSubscriptionFronting(SubscriptionFronting value,boolean byeDpi){
        if(!prefs.edit().putString("subscription_transport_v2",byeDpi?"fronting_byedpi":"fronting").putBoolean("subscription_ech_v1",false)
            .putString("subscription_fronting_v1",value.serialize()).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    /** Reset only global VPN preferences, never profiles, subscriptions, or Android policy. */
    void resetDefaults(){
        if(!prefs.edit().remove("connection_v1").remove("routing_v1").remove("dns_v1")
                .remove("recovery_v1").remove("balance_v1").remove("chain_v1")
                .remove("byedpi_connection_v1").remove("byedpi_dns_v1").remove("whitelist_connection_v1").remove("whitelist_dns_v1").remove("subscription_ech_doh_v1").remove("subscription_ech_v1").remove("subscription_transport_v2").remove("subscription_auto_modes_v1").remove("subscription_relay_yandex_s3_v1").remove("subscription_relay_vk_s3_v1").remove("subscription_relay_selectel_s3_v1").remove("vpn_relay_yandex_s3_v1").remove("vpn_relay_vk_s3_v1").remove("vpn_relay_selectel_s3_v1").remove("whitelist_relay_yandex_s3_v1").remove("whitelist_relay_vk_s3_v1").remove("whitelist_relay_selectel_s3_v1").remove("whitelist_local_relay_yandex_s3_v1").remove("whitelist_local_relay_vk_s3_v1").remove("whitelist_local_relay_selectel_s3_v1").remove("subscription_relay_webrtc_relay_v1").remove("vpn_relay_webrtc_relay_v1").remove("whitelist_relay_webrtc_relay_v1").remove("whitelist_local_relay_webrtc_relay_v1").remove("subscription_relay_turn_relay_v1").remove("vpn_relay_turn_relay_v1").remove("whitelist_relay_turn_relay_v1").remove("whitelist_local_relay_turn_relay_v1").remove("subscription_relay_masque_relay_v1").remove("vpn_relay_masque_relay_v1").remove("whitelist_relay_masque_relay_v1").remove("whitelist_local_relay_masque_relay_v1").remove("subscription_relay_icmp_relay_v1").remove("vpn_relay_icmp_relay_v1").remove("whitelist_local_relay_icmp_relay_v1").remove("whitelist_relay_icmp_relay_v1").remove("subscription_relay_dns_tunnel_v1").remove("subscription_relay_api_relay_v1").remove("vpn_relay_auto_v1").remove("whitelist_relay_auto_v1").remove("whitelist_local_relay_auto_v1").remove("vpn_relay_transport_v1").remove("vpn_relay_dns_tunnel_v1").remove("vpn_relay_api_relay_v1").remove("whitelist_local_relay_transport_v1").remove("whitelist_local_relay_dns_tunnel_v1").remove("whitelist_local_relay_api_relay_v1").remove("whitelist_relay_transport_v1").remove("whitelist_relay_dns_tunnel_v1").remove("whitelist_relay_api_relay_v1").remove("subscription_fronting_v1").remove("auto_measure_speed_v2").remove("routing_presets_v1").commit())
            throw new IllegalStateException("Не удалось вернуть настройки");
    }
    RoutingSettings.Mode routingMode(){
        String saved=prefs.getString("routing_v1",null);
        if(saved==null)return RoutingSettings.Mode.GLOBAL;
        try{return RoutingSettings.Mode.valueOf(new org.json.JSONObject(saved).getString("mode"));}
        catch(Exception invalid){throw new IllegalArgumentException("Повреждены настройки маршрутизации");}
    }
    RoutingSettings routing() {
        String saved=prefs.getString("routing_v1",null);
        if(saved==null) return RoutingSettings.defaults();
        try { return RoutingSettings.deserialize(saved); }
        catch(Exception e) { throw new IllegalArgumentException("Повреждены настройки маршрутизации"); }
    }
    ConnectionSettings connection() {
        String saved=profileValue(connectionKey,"connection_v1");
        if(saved==null)return profileValue(dnsKey,"dns_v1")==null?ConnectionSettings.liveDefaults():ConnectionSettings.defaults();
        try {return ConnectionSettings.deserialize(saved);}
        catch(Exception e){throw new IllegalArgumentException("Повреждены настройки подключения");}
    }
    ConnectionSettings connectionForPureByeDpi(){
        // Independent tun2socks requires dual stack. Do not impose the
        // standard VPN's new IPv4 default on an unconfigured pure session.
        return profileValue(connectionKey,"connection_v1")!=null?connection():ConnectionSettings.defaults();
    }
    void saveConnection(ConnectionSettings value) {
        try {
            DnsSettings paired=dns();value.validateDns(paired);
            android.content.SharedPreferences.Editor editor=prefs.edit().putString(connectionKey,value.serialize());
            if(!prefs.contains(dnsKey))editor.putString(dnsKey,paired.serialize());
            if(!editor.commit())
                throw new IllegalStateException("Не удалось сохранить подключение");
        } catch(org.json.JSONException e){throw new IllegalArgumentException("Некорректные настройки подключения");}
    }
    RecoverySettings recovery() {
        String saved=prefs.getString("recovery_v1",null);
        if(saved==null)return RecoverySettings.defaults();
        try{return RecoverySettings.deserialize(saved);}
        catch(Exception e){throw new IllegalArgumentException("Повреждены настройки восстановления");}
    }
    void saveAll(ConnectionSettings connection,RoutingSettings routing,DnsSettings dns) {
        saveAll(connection,routing,dns,recovery());
    }
    BalanceSettings balance() {
        String saved=prefs.getString("balance_v1",null);
        if(saved==null)return BalanceSettings.defaults();
        try{return BalanceSettings.deserialize(saved);}
        catch(Exception e){throw new IllegalArgumentException("Повреждены настройки автовыбора");}
    }
    void saveAll(ConnectionSettings connection,RoutingSettings routing,DnsSettings dns,RecoverySettings recovery) {
        saveAll(connection,routing,dns,recovery,balance());
    }
    ChainSettings chain() {
        String saved=prefs.getString("chain_v1",null);
        if(saved==null)return ChainSettings.defaults();
        try{return ChainSettings.deserialize(saved);}
        catch(Exception e){throw new IllegalArgumentException("Повреждены настройки цепочки");}
    }
    void saveAll(ConnectionSettings connection,RoutingSettings routing,DnsSettings dns,RecoverySettings recovery,BalanceSettings balance) {
        saveAll(connection,routing,dns,recovery,balance,chain());
    }
    void saveAll(ConnectionSettings connection,RoutingSettings routing,DnsSettings dns,RecoverySettings recovery,BalanceSettings balance,ChainSettings chain) {
        validateLocalRouting(routing.mode);dns.validate(routing);connection.validateDns(dns);
        try {
            if(!prefs.edit().putString(connectionKey,connection.serialize())
                .putString("routing_v1",routing.serialize()).putString(dnsKey,dns.serialize()).putString("recovery_v1",recovery.serialize()).putString("balance_v1",balance.serialize()).putString("chain_v1",chain.serialize()).commit())
                throw new IllegalStateException("Не удалось сохранить настройки");
        } catch(org.json.JSONException e){throw new IllegalArgumentException("Некорректные настройки");}
    }
    DnsSettings dns() {
        String saved=profileValue(dnsKey,"dns_v1");
        if(saved==null)return profileValue(connectionKey,"connection_v1")==null?DnsSettings.liveDefaults():DnsSettings.defaults();
        try {return DnsSettings.deserialize(saved);}
        catch(Exception e){throw new IllegalArgumentException("Повреждены настройки DNS");}
    }
    void saveDns(DnsSettings settings) {
        settings.validate(routing());
        ConnectionSettings paired=connection();paired.validateDns(settings);
        try {
            android.content.SharedPreferences.Editor editor=prefs.edit().putString(dnsKey,settings.serialize());
            if(!prefs.contains(connectionKey))editor.putString(connectionKey,paired.serialize());
            if(!editor.commit())
                throw new IllegalStateException("Не удалось сохранить DNS");
        } catch(org.json.JSONException e){throw new IllegalArgumentException("Некорректные настройки DNS");}
    }
    /** Keep inactive presets intact; active settings and snapshot change in one transaction. */
    RoutingSettings selectRoutingPreset(RoutingSettings.Mode mode) {
        return selectRoutingPreset(mode,RoutingSettings.Action.PROXY);
    }
    boolean hasRoutingPreset(RoutingSettings.Mode mode){
        try{return new org.json.JSONObject(prefs.getString("routing_presets_v1","{}")).has(mode.name());}
        catch(org.json.JSONException invalid){throw new IllegalArgumentException("Повреждены сохранённые пресеты");}
    }
    RoutingSettings selectRoutingPreset(RoutingSettings.Mode mode,RoutingSettings.Action destination) {
        return selectRoutingPreset(mode,destination,null);
    }
    RoutingSettings selectRoutingPreset(RoutingSettings.Mode mode,RoutingSettings.Action destination,RoutingSettings.Action fallback) {
        validateLocalRouting(mode);
        RoutingSettings old=routing();
        if(RoutingPresetEditor.key(old.mode)==mode)return old;
        try {
            org.json.JSONObject drafts=new org.json.JSONObject(prefs.getString("routing_presets_v1","{}"));
            drafts.put(RoutingPresetEditor.key(old.mode).name(),old.serialize());
            RoutingSettings next=drafts.has(mode.name())?
                RoutingPresetEditor.restore(RoutingSettings.deserialize(drafts.getString(mode.name())),old):
                RoutingPresetEditor.fresh(old,mode,destination,fallback);
            dns().validate(next);
            if(!prefs.edit().putString("routing_v1",next.serialize())
                    .putString("routing_presets_v1",drafts.toString()).commit())
                throw new IllegalStateException("Не удалось сохранить пресет");
            return next;
        }catch(org.json.JSONException e){throw new IllegalArgumentException("Повреждены сохранённые пресеты");}
    }
    void saveRouting(RoutingSettings settings) {
        validateLocalRouting(settings.mode);dns().validate(settings);
        try {
            if(!prefs.edit().putString("routing_v1",settings.serialize()).commit())
                throw new IllegalStateException("Не удалось сохранить маршрутизацию");
        } catch(org.json.JSONException e) { throw new IllegalArgumentException("Некорректные настройки"); }
    }
}
