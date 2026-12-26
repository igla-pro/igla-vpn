package pro.igla.vpn;

import android.content.Context;
import android.content.SharedPreferences;

/** Device-wide requested mode. The service reports the actual mode separately. */
enum ConnectionMode {
    VPN("VPN"), COMBINED("VPN + ByeDPI"), ONLY("ByeDPI Only"), HYBRID("VPN + ByeDPI · по правилам"), LOCAL_DPI("ByeDPI · по правилам"), DIRECT("Direct");
    final String label;
    ConnectionMode(String label){this.label=label;}
    boolean vpnEnabled(){return this==VPN||this==COMBINED||this==HYBRID;}
    boolean byeDpiEnabled(){return this!=VPN&&this!=DIRECT;}
    boolean localRouted(){return this==LOCAL_DPI||this==DIRECT;}
    boolean localSession(){return localRouted()||this==ONLY;}
    static ConnectionMode switches(boolean vpn,boolean byeDpi){
        return vpn?(byeDpi?COMBINED:VPN):(byeDpi?ONLY:DIRECT);
    }
    static boolean routingLocked(Context context){
        if(!BuildConfig.SINGLE_APK_TUN)return false;
        try{return RoutingPresetEditor.editable(new SettingsRepository(context,false).routingMode());}
        catch(RuntimeException invalid){return false;}
    }
    private static final String WHITELIST="whitelist_enabled_v1", LOCAL="whitelist_local_v1", VPN_DPI="vpn_byedpi_enabled_v1";
    private static final String NO_VPN="no_vpn_v1";
    /** One-time migration: the old noVPN switch becomes a saved routing preset. */
    static synchronized void migrateNoVpn(Context context){
        if(!BuildConfig.SINGLE_APK_TUN)return;
        SharedPreferences settings=context.getSharedPreferences("igla_settings",Context.MODE_PRIVATE);
        if(settings.getBoolean("no_vpn_routing_migrated_v1",false))return;
        try{
            String raw=settings.getString("routing_v1",null);
            SharedPreferences.Editor e=settings.edit();
            boolean legacy=ByeDpiCatalog.prefs(context).getBoolean(NO_VPN,savedMode(context)==ONLY||savedMode(context)==LOCAL_DPI);
            if(legacy&&(raw==null||RoutingSettings.Mode.GLOBAL.name().equals(new org.json.JSONObject(raw).getString("mode")))){
                RoutingSettings old=raw==null?RoutingSettings.defaults():RoutingSettings.deserialize(raw);
                org.json.JSONObject drafts=new org.json.JSONObject(settings.getString("routing_presets_v1","{}"));
                drafts.put(RoutingSettings.Mode.GLOBAL.name(),old.serialize());
                RoutingSettings next=new RoutingSettings(RoutingSettings.Mode.NO_VPN,old.apps,old.sites,old.packages,
                    java.util.Collections.emptyList(),old.blockAds,old.ads,RoutingSettings.DomainStrategy.AS_IS,false,null,old.udpRules);
                e.putString("routing_v1",next.serialize()).putString("routing_presets_v1",drafts.toString());
            }
            if(!e.putBoolean("no_vpn_routing_migrated_v1",true).commit())
                throw new IllegalStateException("Не удалось перенести режим noVPN");
        }catch(org.json.JSONException invalid){throw new IllegalArgumentException("Повреждены настройки маршрутизации",invalid);}
    }
    private static RoutingSettings.Mode routingMode(Context context){
        try{
            migrateNoVpn(context);
            String saved=context.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).getString("routing_v1",null);
            return saved==null?RoutingSettings.Mode.GLOBAL:RoutingSettings.Mode.valueOf(new org.json.JSONObject(saved).getString("mode"));
        }
        catch(Exception invalid){return null;}
    }
    static boolean whitelistEnabled(Context context){return BuildConfig.SINGLE_APK_TUN&&routingMode(context)==RoutingSettings.Mode.WHITELIST;}
    static boolean whitelistLocal(Context context){return whitelistEnabled(context);}
    private static ConnectionMode savedMode(Context context){
        SharedPreferences p=ByeDpiCatalog.prefs(context);
        try{return valueOf(p.getString("connection_mode",p.getBoolean("combined",false)?COMBINED.name():VPN.name()));}
        catch(IllegalArgumentException|ClassCastException invalid){return VPN;}
    }
    static boolean noVpnEnabled(Context context){
        return BuildConfig.SINGLE_APK_TUN&&routingMode(context)==RoutingSettings.Mode.NO_VPN;
    }
    static void saveNoVpn(Context context,boolean enabled,boolean dpi){
        // Compatibility with legacy callers: never reset unrelated routing presets.
        if(enabled||noVpnEnabled(context)){
            new SettingsRepository(context,false).selectRoutingPreset(enabled?
                RoutingSettings.Mode.NO_VPN:RoutingSettings.Mode.GLOBAL);
        }
    }
    static boolean vpnByeDpiEnabled(Context context){
        ProfileCatalog profiles=new ProfileCatalog(context);
        return BuildConfig.SINGLE_APK_TUN&&profiles.byeDpi(profiles.id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.VPN));
    }
    static ConnectionMode normalVpnMode(Context context){
        if(!BuildConfig.SINGLE_APK_TUN)return VPN;
        if(routingLocked(context))return HYBRID;
        return globalRouting(context)&&vpnByeDpiEnabled(context)?COMBINED:VPN;
    }
    static void saveVpnByeDpi(Context context,boolean enabled){
        ProfileCatalog profiles=new ProfileCatalog(context);
        profiles.saveByeDpi(profiles.id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.VPN),enabled);
    }
    static boolean globalRouting(Context context){return routingMode(context)==RoutingSettings.Mode.GLOBAL;}
    static boolean explicitByeDpiEnabled(Context context){
        if(!noVpnEnabled(context))return false;
        ProfileCatalog profiles=new ProfileCatalog(context);
        return profiles.byeDpi(profiles.id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.DIRECT));
    }
    static ConnectionMode whitelistRoute(Context context,boolean local){
        try{
            RoutingSettings routing=new SettingsRepository(context,true).routing();
            return routing.usesByeDpi()||routing.usesByeDpiUdp()||
                ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(context))==ByeDpiUdpPolicy.BYEDPI?LOCAL_DPI:DIRECT;
        }catch(RuntimeException invalid){return DIRECT;}
    }
    static void saveWhitelistExit(Context context,boolean local){}
    static void saveWhitelist(Context context,boolean enabled,boolean local){
        if(enabled)throw new IllegalArgumentException("Выберите пресет Белые списки");
        saveNoVpn(context,false,false);
    }
    static ConnectionMode read(Context context){
        if(!BuildConfig.SINGLE_APK_TUN)return VPN;
        if(whitelistEnabled(context))return whitelistRoute(context,true);
        if(noVpnEnabled(context))return explicitByeDpiEnabled(context)?LOCAL_DPI:DIRECT;
        return normalVpnMode(context);
    }
    /** noVPN uses a transient local route, never modifies either saved preset. */
    static RoutingSettings localRouting(Context context,RoutingSettings saved){
        if(!noVpnEnabled(context))return saved;
        return new RoutingSettings(RoutingSettings.Mode.CUSTOM,saved.apps,saved.sites,saved.packages,
            java.util.Collections.emptyList(),saved.blockAds,saved.ads,RoutingSettings.DomainStrategy.AS_IS,false,
            explicitByeDpiEnabled(context)?RoutingSettings.Action.BYEDPI:!"off".equals(RelaySettings.localMode(context))?RoutingSettings.Action.PROXY:RoutingSettings.Action.DIRECT,saved.udpRules);
    }
    void save(Context context){
        if(this==ONLY||this==LOCAL_DPI||this==DIRECT){ProfileCatalog p=new ProfileCatalog(context);p.saveByeDpi(p.id(ProfileCatalog.Kind.TRANSPORT,ProfileCatalog.Use.DIRECT),this!=DIRECT);saveNoVpn(context,true,this!=DIRECT);return;}
        saveNoVpn(context,false,false);saveVpnByeDpi(context,this==COMBINED);
    }
    static boolean compatible(EngineManager.Candidate c){
        try{return ChainSettings.byeDpiUnsupported(c.config,c.engine.usesHostTun())==null;}
        catch(org.json.JSONException invalid){return false;}
    }
    static boolean compatible(EngineManager engines,Profile profile){
        if(profile.isAwg())return false;
        for(EngineManager.Candidate c:engines.candidates(profile))if(compatible(c))return true;
        return false;
    }
}
