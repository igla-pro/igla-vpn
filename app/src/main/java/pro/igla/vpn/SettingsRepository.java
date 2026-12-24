package pro.igla.vpn;
import android.content.Context;
final class SettingsRepository {
    private final android.content.SharedPreferences prefs;
    SettingsRepository(Context context) { prefs=context.getSharedPreferences("igla_settings",Context.MODE_PRIVATE); }
    // 0.9.9.45 enables one automatic measurement after verified connection.
    // The new key resets the former default-off choice once; users can opt out.
    boolean autoMeasureSpeed(){return prefs.getBoolean("auto_measure_speed_v2",true);}
    void saveAutoMeasureSpeed(boolean enabled){prefs.edit().putBoolean("auto_measure_speed_v2",enabled).apply();}
    String subscriptionMode(){
        String mode=prefs.getString("subscription_transport_v2",prefs.getBoolean("subscription_ech_v1",false)?"ech":"https");
        if(!"https".equals(mode)&&!"ech".equals(mode)&&!"fronting".equals(mode))throw new IllegalArgumentException("Неверный режим загрузки подписок");
        return mode;
    }
    boolean subscriptionEch(){return "ech".equals(subscriptionMode());}
    void saveSubscriptionEch(boolean enabled){
        if(!prefs.edit().putString("subscription_transport_v2",enabled?"ech":"https").putBoolean("subscription_ech_v1",enabled).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    SubscriptionFronting subscriptionFronting(){
        String value=prefs.getString("subscription_fronting_v1",null);
        return value==null?null:SubscriptionFronting.parse(value);
    }
    void saveSubscriptionFronting(SubscriptionFronting value){
        if(!prefs.edit().putString("subscription_transport_v2","fronting").putBoolean("subscription_ech_v1",false)
            .putString("subscription_fronting_v1",value.serialize()).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    /** Reset only global VPN preferences, never profiles, subscriptions, or Android policy. */
    void resetDefaults(){
        if(!prefs.edit().remove("connection_v1").remove("routing_v1").remove("dns_v1")
                .remove("recovery_v1").remove("balance_v1").remove("chain_v1")
                .remove("subscription_ech_v1").remove("subscription_transport_v2").remove("subscription_fronting_v1").remove("auto_measure_speed_v2").remove("routing_presets_v1").commit())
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
        String saved=prefs.getString("connection_v1",null);
        if(saved==null)return !prefs.contains("dns_v1")?ConnectionSettings.liveDefaults():ConnectionSettings.defaults();
        try {return ConnectionSettings.deserialize(saved);}
        catch(Exception e){throw new IllegalArgumentException("Повреждены настройки подключения");}
    }
    ConnectionSettings connectionForPureByeDpi(){
        // Independent tun2socks requires dual stack. Do not impose the
        // standard VPN's new IPv4 default on an unconfigured pure session.
        return prefs.contains("connection_v1")?connection():ConnectionSettings.defaults();
    }
    void saveConnection(ConnectionSettings value) {
        try {
            DnsSettings paired=dns();value.validateDns(paired);
            android.content.SharedPreferences.Editor editor=prefs.edit().putString("connection_v1",value.serialize());
            if(!prefs.contains("dns_v1"))editor.putString("dns_v1",paired.serialize());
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
        dns.validate(routing);connection.validateDns(dns);
        try {
            if(!prefs.edit().putString("connection_v1",connection.serialize())
                .putString("routing_v1",routing.serialize()).putString("dns_v1",dns.serialize()).putString("recovery_v1",recovery.serialize()).putString("balance_v1",balance.serialize()).putString("chain_v1",chain.serialize()).commit())
                throw new IllegalStateException("Не удалось сохранить настройки");
        } catch(org.json.JSONException e){throw new IllegalArgumentException("Некорректные настройки");}
    }
    DnsSettings dns() {
        String saved=prefs.getString("dns_v1",null);
        if(saved==null)return !prefs.contains("connection_v1")?DnsSettings.liveDefaults():DnsSettings.defaults();
        try {return DnsSettings.deserialize(saved);}
        catch(Exception e){throw new IllegalArgumentException("Повреждены настройки DNS");}
    }
    void saveDns(DnsSettings settings) {
        settings.validate(routing());
        ConnectionSettings paired=connection();paired.validateDns(settings);
        try {
            android.content.SharedPreferences.Editor editor=prefs.edit().putString("dns_v1",settings.serialize());
            if(!prefs.contains("connection_v1"))editor.putString("connection_v1",paired.serialize());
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
        dns().validate(settings);
        try {
            if(!prefs.edit().putString("routing_v1",settings.serialize()).commit())
                throw new IllegalStateException("Не удалось сохранить маршрутизацию");
        } catch(org.json.JSONException e) { throw new IllegalArgumentException("Некорректные настройки"); }
    }
}
