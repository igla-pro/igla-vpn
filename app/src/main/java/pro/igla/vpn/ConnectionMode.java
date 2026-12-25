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
    static boolean whitelistEnabled(Context context){
        return BuildConfig.SINGLE_APK_TUN&&ByeDpiCatalog.prefs(context).getBoolean(WHITELIST,false);
    }
    static boolean whitelistLocal(Context context){return ByeDpiCatalog.prefs(context).getBoolean(LOCAL,false);}
    private static ConnectionMode savedMode(Context context){
        SharedPreferences p=ByeDpiCatalog.prefs(context);
        try{return valueOf(p.getString("connection_mode",p.getBoolean("combined",false)?COMBINED.name():VPN.name()));}
        catch(IllegalArgumentException|ClassCastException invalid){return VPN;}
    }
    // Preserve the old combined selection during upgrade, separately from standalone ByeDPI.
    static boolean vpnByeDpiEnabled(Context context){
        ConnectionMode old=savedMode(context);
        return BuildConfig.SINGLE_APK_TUN&&ByeDpiCatalog.prefs(context).getBoolean(VPN_DPI,old==COMBINED||old==HYBRID);
    }
    static ConnectionMode normalVpnMode(Context context){
        if(!BuildConfig.SINGLE_APK_TUN)return VPN;
        if(routingLocked(context))return HYBRID;
        return globalRouting(context)&&vpnByeDpiEnabled(context)?COMBINED:VPN;
    }
    static void saveVpnByeDpi(Context context,boolean enabled){
        SharedPreferences.Editor edit=ByeDpiCatalog.prefs(context).edit().putBoolean(VPN_DPI,enabled);
        // An inactive VPN option must not exit an active standalone/whitelist mode.
        if(!whitelistEnabled(context)&&savedMode(context)!=ONLY&&savedMode(context)!=LOCAL_DPI)
            edit.putString("connection_mode",enabled?COMBINED.name():VPN.name()).putBoolean("combined",enabled);
        if(!edit.commit())throw new IllegalStateException("Не удалось сохранить ByeDPI для VPN");
    }
    static boolean globalRouting(Context context){
        try{return new SettingsRepository(context,false).routingMode()==RoutingSettings.Mode.GLOBAL;}
        catch(RuntimeException invalid){return false;}
    }
    static boolean explicitByeDpiEnabled(Context context){
        if(!BuildConfig.SINGLE_APK_TUN||whitelistEnabled(context)||!globalRouting(context))return false;
        ConnectionMode saved=savedMode(context);
        return saved==ONLY||saved==LOCAL_DPI;
    }
    static ConnectionMode whitelistRoute(Context context,boolean local){
        if(!local)return routingLocked(context)?HYBRID:VPN;
        try{
            RoutingSettings routing=new SettingsRepository(context,true).routing();
            return routing.usesByeDpi()||routing.usesByeDpiUdp()||
                ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(context))==ByeDpiUdpPolicy.BYEDPI?LOCAL_DPI:DIRECT;
        }catch(RuntimeException invalid){return DIRECT;} // service rejects invalid routing before creating TUN
    }
    static void saveWhitelistExit(Context context,boolean local){
        if(!ByeDpiCatalog.prefs(context).edit().putBoolean(LOCAL,local).commit())
            throw new IllegalStateException("Не удалось сохранить выход");
    }
    static void saveWhitelist(Context context,boolean enabled,boolean local){
        // Both main-screen switches are mutually exclusive in persisted state.
        if(!ByeDpiCatalog.prefs(context).edit().putBoolean(WHITELIST,enabled).putBoolean(LOCAL,local)
            .putBoolean(VPN_DPI,vpnByeDpiEnabled(context)).putString("connection_mode",VPN.name()).putBoolean("combined",false).commit())
            throw new IllegalStateException("Не удалось сохранить режим");
    }
    static ConnectionMode read(Context context){
        if(!BuildConfig.SINGLE_APK_TUN)return VPN;
        if(whitelistEnabled(context))return whitelistRoute(context,whitelistLocal(context));
        if(explicitByeDpiEnabled(context))return ONLY;
        return normalVpnMode(context);
    }
    void save(Context context){
        // Entering standalone ByeDPI preserves the previously chosen VPN transport option.
        boolean vpnDpi=this==COMBINED||this!=VPN&&vpnByeDpiEnabled(context);
        SharedPreferences.Editor edit=ByeDpiCatalog.prefs(context).edit().putBoolean(WHITELIST,false)
            .putBoolean(VPN_DPI,vpnDpi).putString("connection_mode",name()).putBoolean("combined",this==COMBINED);
        if(!edit.commit())throw new IllegalStateException("Не удалось сохранить режим");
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
