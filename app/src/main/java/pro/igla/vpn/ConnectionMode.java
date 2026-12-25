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
    private static final String WHITELIST="whitelist_enabled_v1", LOCAL="whitelist_local_v1", DPI_MODE="byedpi_mode_v1";
    static boolean whitelistEnabled(Context context){
        return BuildConfig.SINGLE_APK_TUN&&ByeDpiCatalog.prefs(context).getBoolean(WHITELIST,false);
    }
    static boolean whitelistLocal(Context context){return ByeDpiCatalog.prefs(context).getBoolean(LOCAL,false);}
    static ConnectionMode byeDpiChoice(Context context){
        SharedPreferences p=ByeDpiCatalog.prefs(context);
        String old=p.getString("connection_mode",p.getBoolean("combined",false)?COMBINED.name():VPN.name());
        return ONLY.name().equals(p.getString(DPI_MODE,old))?ONLY:COMBINED;
    }
    static boolean globalRouting(Context context){
        try{return new SettingsRepository(context,false).routingMode()==RoutingSettings.Mode.GLOBAL;}
        catch(RuntimeException invalid){return false;}
    }
    static boolean explicitByeDpiEnabled(Context context){
        if(!BuildConfig.SINGLE_APK_TUN||whitelistEnabled(context)||!globalRouting(context))return false;
        SharedPreferences p=ByeDpiCatalog.prefs(context);
        String saved=p.getString("connection_mode",p.getBoolean("combined",false)?COMBINED.name():VPN.name());
        return COMBINED.name().equals(saved)||ONLY.name().equals(saved)||HYBRID.name().equals(saved)||LOCAL_DPI.name().equals(saved);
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
            .putString(DPI_MODE,byeDpiChoice(context).name()).putString("connection_mode",VPN.name()).putBoolean("combined",false).commit())
            throw new IllegalStateException("Не удалось сохранить режим");
    }
    static void saveByeDpiChoice(Context context,ConnectionMode mode){
        if(mode!=ONLY&&mode!=COMBINED)throw new IllegalArgumentException("Неверный режим ByeDPI");
        SharedPreferences p=ByeDpiCatalog.prefs(context);
        SharedPreferences.Editor edit=p.edit().putString(DPI_MODE,mode.name());
        if(!whitelistEnabled(context)&&globalRouting(context)&&read(context).byeDpiEnabled())
            edit.putString("connection_mode",mode.name()).putBoolean("combined",mode==COMBINED);
        if(!edit.commit())throw new IllegalStateException("Не удалось сохранить режим ByeDPI");
    }
    static ConnectionMode read(Context context){
        if(!BuildConfig.SINGLE_APK_TUN)return VPN;
        if(whitelistEnabled(context))return whitelistRoute(context,whitelistLocal(context));
        if(routingLocked(context))return HYBRID;
        SharedPreferences p=ByeDpiCatalog.prefs(context);
        try{
            ConnectionMode saved=valueOf(p.getString("connection_mode",p.getBoolean("combined",false)?COMBINED.name():VPN.name()));
            // Old switches stored rule-based modes even with no editable preset.
            if(!globalRouting(context))return VPN;
            if(saved==ONLY||saved==LOCAL_DPI)return ONLY;
            if(saved==COMBINED||saved==HYBRID)return COMBINED;
            return VPN;
        }
        catch(IllegalArgumentException|ClassCastException invalid){return VPN;}
    }
    void save(Context context){
        SharedPreferences.Editor edit=ByeDpiCatalog.prefs(context).edit().putBoolean(WHITELIST,false)
            .putString("connection_mode",name()).putBoolean("combined",this==COMBINED);
        if(this==ONLY||this==COMBINED)edit.putString(DPI_MODE,name());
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
