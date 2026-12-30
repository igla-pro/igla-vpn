package pro.igla.vpn;
import android.content.Context;
final class SettingsRepository {
    private final android.content.SharedPreferences prefs;
    private final Context context;
    enum Scope { VPN, BYEDPI, DIRECT, WHITELIST, SCAN }
    private final Scope scope;
    private final String connectionKey,dnsKey,transportId,dnsId;
    private final ProfileCatalog catalog;
    private final ProfileCatalog.Use use;
    private final boolean editingProfile;
    private final String subscriptionId;
    SettingsRepository(Context context) {
        this(context,ConnectionMode.whitelistEnabled(context)?Scope.WHITELIST:ConnectionMode.noVpnEnabled(context)?(ConnectionMode.explicitByeDpiEnabled(context)?Scope.BYEDPI:Scope.DIRECT):Scope.VPN,
            null,ConnectionMode.whitelistEnabled(context)||ConnectionMode.noVpnEnabled(context)?null:new ProfileCatalog(context).currentVpnTransport(),false);
    }
    SettingsRepository(Context context,boolean whitelist) {this(context,whitelist?Scope.WHITELIST:Scope.VPN);}
    SettingsRepository(Context context,Scope scope) {this(context,scope,null,null);}
    SettingsRepository(Context context,Scope scope,String selectedDns,String selectedTransport) {
        this(context,scope,selectedDns,selectedTransport,selectedDns!=null||selectedTransport!=null);
    }
    static SettingsRepository forServer(Context context,Profile profile){
        if(ConnectionMode.noVpnEnabled(context)||ConnectionMode.whitelistEnabled(context))return new SettingsRepository(context);
        return new SettingsRepository(context,Scope.VPN,null,new ProfileCatalog(context).serverTransport(profile),false);
    }
    private SettingsRepository(Context context,Scope scope,String selectedDns,String selectedTransport,boolean editing) {
        this.context=context.getApplicationContext();this.scope=scope;
        prefs=context.getSharedPreferences("igla_settings",Context.MODE_PRIVATE);
        catalog=new ProfileCatalog(context);
        use=scope==Scope.WHITELIST?ProfileCatalog.Use.WHITE:scope==Scope.BYEDPI?ProfileCatalog.Use.BYEDPI:
            scope==Scope.DIRECT?ProfileCatalog.Use.DIRECT:scope==Scope.SCAN?ProfileCatalog.Use.SCAN:ProfileCatalog.Use.VPN;
        editingProfile=editing;
        transportId=selectedTransport==null?catalog.id(ProfileCatalog.Kind.TRANSPORT,use):selectedTransport;
        dnsId=selectedDns==null?catalog.dnsId(transportId):selectedDns;
        subscriptionId=!editing||selectedTransport==null?catalog.id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.SUBSCRIPTIONS):selectedTransport;
        connectionKey=ProfileCatalog.key(ProfileCatalog.Kind.TRANSPORT,transportId,"connection_v1");
        dnsKey=ProfileCatalog.key(ProfileCatalog.Kind.DNS,dnsId,"value");
    }
    String transportId(){return transportId;}
    String subscriptionId(){return subscriptionId;}
    private String subscriptionKey(String key){return ProfileCatalog.key(ProfileCatalog.Kind.TRANSPORT,subscriptionId,key);}
    private String chainKey(){return ProfileCatalog.key(ProfileCatalog.Kind.TRANSPORT,transportId,"chain_v1");}
    // Both single-server and batch checks resolve one transport and its DNS.
    boolean scanUseVpnDns(){
        SettingsRepository scan=scope==Scope.SCAN?this:new SettingsRepository(context,Scope.SCAN);
        return BuildConfig.SINGLE_APK_TUN&&scan.catalog.dns(scan.dnsId).enabled;
    }
    boolean scanUseVpnTransport(){
        if(!BuildConfig.SINGLE_APK_TUN)return false;
        SettingsRepository scan=scope==Scope.SCAN?this:new SettingsRepository(context,Scope.SCAN);
        if(!scan.catalog.scanBaseline(scan.transportId))return true;
        // The migrated baseline stays unmodified until the user actually
        // configures network options, a chain or a relay in its editor.
        try{return !scan.connection().serialize().equals(ConnectionSettings.defaults().serialize())
            ||!scan.catalog.transportFields(scan.transportId).values.isEmpty()||scan.chain().enabled||!"off".equals(RelaySettings.vpnMode(context,false,scan.transportId));}
        catch(org.json.JSONException invalid){throw new IllegalStateException("Некорректный транспорт проверки",invalid);}
    }
    boolean scanByeDpi(){
        SettingsRepository scan=scope==Scope.SCAN?this:new SettingsRepository(context,Scope.SCAN);
        return BuildConfig.SINGLE_APK_TUN&&scan.catalog.byeDpi(scan.transportId);
    }
    String scanSettingsSignature(){
        SettingsRepository scan=new SettingsRepository(context,Scope.SCAN);
        StringBuilder v=new StringBuilder("transport-dns-v1:").append(scan.transportId).append(':').append(scan.dnsId)
            .append(':').append(scan.scanUseVpnDns()).append(':').append(scan.scanUseVpnTransport()).append(':').append(scan.scanByeDpi());
        v.append(':').append(prefs.getString(scan.dnsKey,""));
        String prefix=ProfileCatalog.key(ProfileCatalog.Kind.TRANSPORT,scan.transportId,"");
        java.util.TreeMap<String,Object> all=new java.util.TreeMap<>();
        for(java.util.Map.Entry<String,?> item:prefs.getAll().entrySet())if(item.getKey().startsWith(prefix))all.put(item.getKey(),item.getValue());
        v.append(':').append(all).append(':').append(catalog.preset(ProfileCatalog.Use.SCAN));
        return SubscriptionMetadata.hash(v.toString());
    }
    /** Named profiles were already snapshotted during catalog migration. */
    void initializeModeProfile(){}
    private void validateLocalRouting(RoutingSettings.Mode mode){}
    String subscriptionEchDoh(){
        DnsSettings d=catalog.dns(catalog.dnsId(subscriptionId));
        if(d.vpnSource!=DnsSettings.Source.NETWORK&&d.vpnSource!=DnsSettings.Source.AUTO){
            DnsSettings.Endpoint endpoint=d.vpnEndpoint();
            if("https".equals(endpoint.type))return EchOptions.resolver(endpoint.address());
            throw new IllegalArgumentException("ECH / HTTP3: выбранный профиль DNS должен использовать DoH");
        }
        return subscriptionFallbackDoh();
    }
    String subscriptionFallbackDoh(){return EchOptions.resolver(prefs.getString(subscriptionKey("subscription_ech_doh_v1"),catalog.transport(subscriptionId).echDoh));}
    void saveSubscriptionEchDoh(String value){
        if(!prefs.edit().putString(subscriptionKey("subscription_ech_doh_v1"),EchOptions.resolver(value)).commit())
            throw new IllegalStateException("Не удалось сохранить DNS подписок");
    }
    // 0.9.9.45 enables one automatic measurement after verified connection.
    // The new key resets the former default-off choice once; users can opt out.
    boolean autoMeasureSpeed(){return prefs.getBoolean("auto_measure_speed_v2",true);}
    void saveAutoMeasureSpeed(boolean enabled){prefs.edit().putBoolean("auto_measure_speed_v2",enabled).apply();}
    static final String PRESET_HTTPS="preset_https";
    private String storedSubscriptionMode(){return prefs.getString(subscriptionKey("subscription_transport_v2"),PRESET_HTTPS);}
    String commonHttpsMode(){
        String mode;
        {
            // Existing explicit app plans remain authoritative. A new transport
            // preset derives the supported HTTPS variant without a second setup.
            TransportFields fields=catalog.transportFields(subscriptionId);
            ConnectionSettings options=catalog.transport(subscriptionId);
            String ech=fields.values.get("ech");
            boolean autoEch=ech==null?options.echMode==EchOptions.Mode.AUTO:EchOptions.automatic(ech);

            boolean dpi=catalog.byeDpi(subscriptionId),h3="h3".equals(fields.values.get("cdnHttp"));
            boolean fronting="fronting".equals(fields.values.get("cdnMode"))&&subscriptionFronting()!=null;
            // The HTTPS transport has no HTTP/3 + ByeDPI/fronting combination.
            // Keep the explicit bypass carrier rather than disabling it.
            if(h3&&(dpi||fronting))h3=false;
            if(fronting)mode=dpi?"fronting_byedpi":"fronting";
            else if(h3)mode=autoEch?"http3_ech":"http3";
            else if(autoEch)mode=dpi?"ech_byedpi":options.fragment?"ech_fragment":"ech";
            else mode=dpi?"byedpi":"https";
        }
        return mode;
    }
    String subscriptionMode(){
        String mode=storedSubscriptionMode();
        if(!RelaySettings.enabled(context,subscriptionId)&&java.util.Arrays.asList(RelaySettings.AUTO_ORDER).contains(mode))throw new IllegalArgumentException("Relays отключены; включите HTTPS для подписок");
        if(PRESET_HTTPS.equals(mode))return commonHttpsMode();
        if(!"https".equals(mode)&&!"ech".equals(mode)&&!"fronting".equals(mode)&&!"byedpi".equals(mode)&&!"http3".equals(mode)&&!"http3_ech".equals(mode)&&!"auto_ech".equals(mode)&&!"auto_transport".equals(mode)&&!"ech_fragment".equals(mode)&&!"ech_byedpi".equals(mode)&&!"fronting_byedpi".equals(mode)&&!RelaySettings.DNSTT.equals(mode)&&!RelaySettings.DNS.equals(mode)&&!RelaySettings.API.equals(mode)&&!RelaySettings.ICMP.equals(mode)&&!RelaySettings.MASQUE.equals(mode)&&!RelaySettings.TURN.equals(mode)&&!RelaySettings.WEBRTC.equals(mode)&&!CloudRelay.mode(mode))throw new IllegalArgumentException("Неверный режим загрузки подписок");
        return mode;
    }
    // Priority is stable across loads; ordinary HTTPS is always an explicit opt-in.
    static final String[] AUTO_SUBSCRIPTION_MODES={"http3_ech","ech","ech_fragment","ech_byedpi","fronting","fronting_byedpi",RelaySettings.MASQUE,RelaySettings.WEBRTC,RelaySettings.TURN,RelaySettings.API,RelaySettings.DNS,RelaySettings.DNSTT,RelaySettings.ICMP,RelaySettings.S3,RelaySettings.YANDEX,RelaySettings.VK,RelaySettings.SELECTEL,"byedpi","http3","https",PRESET_HTTPS};
    static final String[] AUTO_SUBSCRIPTION_LABELS={"HTTP/3 + ECH","CDN + ECH","ECH + TLS Fragment","ECH + ByeDPI","Domain Fronting","Domain Fronting + ByeDPI","MASQUE","WebRTC","TURN","HTTPS API relay","DNS-туннель","DNSTT + SSH","ICMP relay","S3","Yandex Cloud S3","VK Cloud S3","Selectel S3","HTTPS + ByeDPI","HTTP/3 без ECH","Обычный HTTPS","HTTPS из пресета"};
    private java.util.List<String> storedSubscriptionAutoModes(){
        java.util.Set<String> allowed=prefs.getStringSet(subscriptionKey("subscription_auto_modes_v1"),new java.util.HashSet<>(java.util.Arrays.asList("http3_ech","ech")));
        return orderedModes(allowed,prefs.getString(subscriptionKey("subscription_auto_order_v2"),""),AUTO_SUBSCRIPTION_MODES);
    }
    java.util.List<String> subscriptionAutoModes(){
        java.util.List<String> result=new java.util.ArrayList<>();
        for(String mode:storedSubscriptionAutoModes()){
            if(!RelaySettings.enabled(context,subscriptionId)&&java.util.Arrays.asList(RelaySettings.AUTO_ORDER).contains(mode))continue;
            String actual=PRESET_HTTPS.equals(mode)?commonHttpsMode():mode;
            if(!result.contains(actual))result.add(actual);
        }
        return result;
    }
    static java.util.List<String> orderedModes(java.util.Set<String> allowed,String saved,String[] defaults){
        java.util.List<String> order=new java.util.ArrayList<>();
        java.util.List<String> known=java.util.Arrays.asList(defaults);
        for(String mode:saved.split(","))if(allowed.contains(mode)&&known.contains(mode)&&!order.contains(mode))order.add(mode);
        for(String mode:defaults)if(allowed.contains(mode)&&!order.contains(mode))order.add(mode);
        return order;
    }
    java.util.List<String> subscriptionPlan(){
        String mode=storedSubscriptionMode();
        if("auto_transport".equals(mode))return storedSubscriptionAutoModes();
        return new java.util.ArrayList<>("auto_ech".equals(mode)?java.util.Arrays.asList("ech","ech_byedpi"):java.util.Collections.singletonList(mode));
    }
    void saveSubscriptionPlan(java.util.List<String> modes,java.util.Map<String,RelaySettings> relays,SubscriptionFronting fronting){
        android.content.SharedPreferences.Editor e=prefs.edit();
        writeSubscriptionPlan(e,modes,relays,fronting);
        if(!e.commit())throw new IllegalStateException("Не удалось сохранить транспорт");
    }
    void writeSubscriptionPlan(android.content.SharedPreferences.Editor e,java.util.List<String> modes,java.util.Map<String,RelaySettings> relays,SubscriptionFronting fronting){
        java.util.Set<String> copy=new java.util.HashSet<>(modes);
        if(copy.isEmpty()||copy.size()!=modes.size()||!java.util.Arrays.asList(AUTO_SUBSCRIPTION_MODES).containsAll(copy))
            throw new IllegalArgumentException("Добавьте хотя бы один уникальный транспорт");
        for(String mode:modes){
            if(mode.contains("byedpi")&&!ByeDpiScanner.available(context))throw new IllegalArgumentException("ByeDPI отсутствует в сборке");
            if(mode.contains("ech")||mode.startsWith("http3")||mode.startsWith("fronting"))subscriptionEchDoh();
            if(mode.startsWith("fronting")&&fronting==null&&subscriptionFronting()==null)throw new IllegalArgumentException("Настройте Domain Fronting");
            if(java.util.Arrays.asList(RelaySettings.AUTO_ORDER).contains(mode)&&!relays.containsKey(mode)&&RelaySettings.readSubscription(context,mode,subscriptionId)==null)
                throw new IllegalArgumentException("Настройте "+RelaySettings.label(mode));
        }
        String mode=modes.size()==1?modes.get(0):"auto_transport";
        e.putStringSet(subscriptionKey("subscription_auto_modes_v1"),copy)
            .putString(subscriptionKey("subscription_auto_order_v2"),String.join(",",modes))
            .putString(subscriptionKey("subscription_transport_v2"),mode).putBoolean(subscriptionKey("subscription_ech_v1"),mode.contains("ech"));
        if(fronting!=null&&(copy.contains(PRESET_HTTPS)||copy.contains("fronting")||copy.contains("fronting_byedpi")))e.putString(subscriptionKey("subscription_fronting_v1"),fronting.serialize());
        for(RelaySettings cfg:relays.values())if(copy.contains(cfg.mode))RelaySettings.writeSubscriptionConfig(context,e,cfg,subscriptionId);
    }
    void saveSubscriptionAutoModes(java.util.Set<String> modes){
        java.util.Set<String> copy=new java.util.HashSet<>(modes);
        if(copy.isEmpty()||!java.util.Arrays.asList(AUTO_SUBSCRIPTION_MODES).containsAll(copy))
            throw new IllegalArgumentException("Выберите хотя бы один транспорт");
        if(!prefs.edit().putStringSet(subscriptionKey("subscription_auto_modes_v1"),copy).remove(subscriptionKey("subscription_auto_order_v2"))
            .putString(subscriptionKey("subscription_transport_v2"),"auto_transport").putBoolean(subscriptionKey("subscription_ech_v1"),false).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionByeDpi(){
        if(!prefs.edit().putString(subscriptionKey("subscription_transport_v2"),"byedpi").putBoolean(subscriptionKey("subscription_ech_v1"),false).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    boolean subscriptionEch(){return "ech".equals(subscriptionMode())||"ech_byedpi".equals(subscriptionMode())||"auto_ech".equals(subscriptionMode())||"ech_fragment".equals(subscriptionMode())||"http3_ech".equals(subscriptionMode());}
    void saveSubscriptionEchFragment(){
        if(!prefs.edit().putString(subscriptionKey("subscription_transport_v2"),"ech_fragment").putBoolean(subscriptionKey("subscription_ech_v1"),true).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionAutoEch(){
        if(!prefs.edit().putString(subscriptionKey("subscription_transport_v2"),"auto_ech").putBoolean(subscriptionKey("subscription_ech_v1"),true).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionHttp3Ech(){
        if(!prefs.edit().putString(subscriptionKey("subscription_transport_v2"),"http3_ech").putBoolean(subscriptionKey("subscription_ech_v1"),true).commit())throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionHttp3(){
        if(!prefs.edit().putString(subscriptionKey("subscription_transport_v2"),"http3").putBoolean(subscriptionKey("subscription_ech_v1"),false).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionEchByeDpi(){
        if(!prefs.edit().putString(subscriptionKey("subscription_transport_v2"),"ech_byedpi").putBoolean(subscriptionKey("subscription_ech_v1"),true).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    void saveSubscriptionEch(boolean enabled){
        if(!prefs.edit().putString(subscriptionKey("subscription_transport_v2"),enabled?"ech":"https").putBoolean(subscriptionKey("subscription_ech_v1"),enabled).commit())
            throw new IllegalStateException("Не удалось сохранить режим загрузки");
    }
    SubscriptionFronting legacySubscriptionFronting(){
        String value=prefs.getString(subscriptionKey("subscription_fronting_v1"),null);
        return value==null?null:SubscriptionFronting.parse(value);
    }
    SubscriptionFronting subscriptionFronting(){
        TransportFields fields=catalog.transportFields(subscriptionId);
        if(fields.cdnEndpoint!=null){
            if("fronting".equals(fields.values.get("cdnMode")))return fields.fronting();
            // Explicit legacy fronting plans survive until HTTPS is migrated in settings.
            if(subscriptionPlan().stream().anyMatch(mode->mode.startsWith("fronting")))return legacySubscriptionFronting();
            return null;
        }
        return legacySubscriptionFronting();
    }
    void saveSubscriptionFronting(SubscriptionFronting value){saveSubscriptionFronting(value,false);}
    void saveSubscriptionFronting(SubscriptionFronting value,boolean byeDpi){
        if(!prefs.edit().putString(subscriptionKey("subscription_transport_v2"),byeDpi?"fronting_byedpi":"fronting").putBoolean(subscriptionKey("subscription_ech_v1"),false)
            .putString(subscriptionKey("subscription_fronting_v1"),value.serialize()).commit())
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
        ConnectionMode.migrateNoVpn(context);
        String saved=prefs.getString("routing_v1",null);
        if(saved==null)return RoutingSettings.Mode.GLOBAL;
        try{return RoutingSettings.Mode.valueOf(new org.json.JSONObject(saved).getString("mode"));}
        catch(Exception invalid){throw new IllegalArgumentException("Повреждены настройки маршрутизации");}
    }
    RoutingSettings routing() {
        ConnectionMode.migrateNoVpn(context);
        String saved=prefs.getString("routing_v1",null);
        if(saved==null) return RoutingSettings.defaults();
        try { return RoutingSettings.deserialize(saved); }
        catch(Exception e) { throw new IllegalArgumentException("Повреждены настройки маршрутизации"); }
    }
    /** Routing is global and independent of the transport/server preset. */
    RoutingSettings effectiveRouting(){return routing();}
    void selectNamedRouting(String id){
        RoutingSettings next=RoutingPresetEditor.restore(catalog.routingProfile(id),routing());
        validateLocalRouting(next.mode);dns().validate(next);
        try{
            if(!prefs.edit().putString("routing_v1",next.serialize()).putString(ProfileCatalog.ACTIVE_ROUTING,id).commit())
                throw new IllegalStateException("Не удалось сохранить маршрутизацию");
        }catch(org.json.JSONException e){throw new IllegalArgumentException("Некорректные настройки");}
    }
    ConnectionSettings connection(){return catalog.transport(transportId);}
    ConnectionSettings connectionForPureByeDpi(){return connection();}
    void saveConnection(ConnectionSettings value) {
        if(!editingProfile)value.validateDns(dns());
        try{if(!prefs.edit().putString(connectionKey,value.serialize()).commit())throw new IllegalStateException("Не удалось сохранить подключение");}
        catch(org.json.JSONException e){throw new IllegalArgumentException("Некорректные настройки подключения",e);}
    }
    void saveChain(ChainSettings value){
        try{if(!prefs.edit().putString(chainKey(),value.serialize()).commit())throw new IllegalStateException("Не удалось сохранить цепочку");}
        catch(org.json.JSONException e){throw new IllegalArgumentException("Некорректная цепочка",e);}
    }
    void saveRecovery(RecoverySettings value){try{if(!prefs.edit().putString("recovery_v1",value.serialize()).commit())throw new IllegalStateException("Не удалось сохранить");}catch(org.json.JSONException invalid){throw new IllegalArgumentException(invalid);}}
    void saveBalance(BalanceSettings value){try{if(!prefs.edit().putString("balance_v1",value.serialize()).commit())throw new IllegalStateException("Не удалось сохранить");}catch(org.json.JSONException invalid){throw new IllegalArgumentException(invalid);}}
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
        String saved=prefs.getString(chainKey(),null);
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
                .putString("routing_v1",routing.serialize()).putString(dnsKey,ProfileCatalog.singleFrom(dns,ProfileCatalog.Use.VPN).serialize()).putString("recovery_v1",recovery.serialize()).putString("balance_v1",balance.serialize()).putString(chainKey(),chain.serialize()).commit())
                throw new IllegalStateException("Не удалось сохранить настройки");
        } catch(org.json.JSONException e){throw new IllegalArgumentException("Некорректные настройки");}
    }
    DnsSettings dns(){
        DnsSettings primary=catalog.dns(dnsId);
        if(editingProfile)return primary;
        DnsSettings direct=catalog.dns(catalog.id(ProfileCatalog.Kind.DNS,ProfileCatalog.Use.DIRECT));
        DnsSettings bye=catalog.dns(catalog.id(ProfileCatalog.Kind.DNS,ProfileCatalog.Use.BYEDPI));
        if(scope==Scope.VPN&&primary.split)direct=ProfileCatalog.single(primary.directSource,primary.domestic.address(),primary.strategy,false,primary.hostText());
        boolean local=scope==Scope.DIRECT||scope==Scope.BYEDPI||scope==Scope.WHITELIST&&ConnectionMode.whitelistLocal(context);
        ConnectionSettings transport=connection();
        if(transport.ipMode!=ConnectionSettings.IpMode.DUAL){
            DnsSettings.Strategy strategy=transport.ipMode==ConnectionSettings.IpMode.IPV4?DnsSettings.Strategy.IPV4:DnsSettings.Strategy.IPV6;
            // The selected IP-family is authoritative for traffic and DNS.
            // The saved DNS profile remains unchanged.
            if(primary.strategy!=strategy||primary.fake)android.util.Log.i("IglaSettings","DNS: IP strategy inherited from transport; incompatible FakeDNS omitted");
            primary=ProfileCatalog.single(primary.vpnSource,primary.remote.address(),strategy,false,primary.hostText());
        }
        if(scope==Scope.WHITELIST&&local)direct=primary;
        return ProfileCatalog.aggregate(primary,direct,bye,local);
    }
    DnsSettings subscriptionDns(){return catalog.dns(catalog.dnsId(subscriptionId));}
    void saveDns(DnsSettings settings){
        if(editingProfile){catalog.saveDns(dnsId,settings);return;}
        settings.validate(routing());connection().validateDns(settings);
        catalog.saveDns(dnsId,ProfileCatalog.singleFrom(settings,ProfileCatalog.Use.VPN));
        String direct=catalog.id(ProfileCatalog.Kind.DNS,ProfileCatalog.Use.DIRECT);
        String bye=catalog.id(ProfileCatalog.Kind.DNS,ProfileCatalog.Use.BYEDPI);
        if(!dnsId.equals(direct))catalog.saveDns(direct,ProfileCatalog.singleFrom(settings,ProfileCatalog.Use.DIRECT));
        if(!dnsId.equals(bye)&&!direct.equals(bye))catalog.saveDns(bye,ProfileCatalog.singleFrom(settings,ProfileCatalog.Use.BYEDPI));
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
        if(RoutingPresetEditor.key(old.mode)==mode&&catalog.activeRoutingId().isEmpty())return old;
        try {
            org.json.JSONObject drafts=new org.json.JSONObject(prefs.getString("routing_presets_v1","{}"));
            if(catalog.activeRoutingId().isEmpty())drafts.put(RoutingPresetEditor.key(old.mode).name(),old.serialize());
            RoutingSettings next=drafts.has(mode.name())?
                RoutingPresetEditor.restore(RoutingSettings.deserialize(drafts.getString(mode.name())),old):
                RoutingPresetEditor.fresh(old,mode,destination,fallback);
            if(mode==RoutingSettings.Mode.NO_VPN){
                SettingsRepository local=new SettingsRepository(context,Scope.DIRECT);
                local.dns().validate(next);local.connection().validateDns(local.dns());
            }else if(mode!=RoutingSettings.Mode.WHITELIST){
                SettingsRepository vpn=new SettingsRepository(context,Scope.VPN);
                vpn.dns().validate(next);
            }
            if(!prefs.edit().putString("routing_v1",next.serialize())
                    .putString("routing_presets_v1",drafts.toString()).remove(ProfileCatalog.ACTIVE_ROUTING).commit())
                throw new IllegalStateException("Не удалось сохранить пресет");
            return next;
        }catch(org.json.JSONException e){throw new IllegalArgumentException("Повреждены сохранённые пресеты");}
    }
    void saveRouting(RoutingSettings settings) {
        validateLocalRouting(settings.mode);if(settings.mode!=RoutingSettings.Mode.WHITELIST)dns().validate(settings);
        try {
            if(!prefs.edit().putString("routing_v1",settings.serialize()).commit())
                throw new IllegalStateException("Не удалось сохранить маршрутизацию");
        } catch(org.json.JSONException e) { throw new IllegalArgumentException("Некорректные настройки"); }
    }
}

