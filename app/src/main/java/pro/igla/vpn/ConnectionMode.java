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
        try{return RoutingPresetEditor.editable(new SettingsRepository(context).routingMode());}
        catch(RuntimeException invalid){return false;}
    }
    static ConnectionMode read(Context context){
        if(routingLocked(context))return HYBRID;
        SharedPreferences p=ByeDpiCatalog.prefs(context);
        try{
            ConnectionMode saved=valueOf(p.getString("connection_mode",p.getBoolean("combined",false)?COMBINED.name():VPN.name()));
            // Old switches stored rule-based modes even with no editable preset.
            if(saved==LOCAL_DPI)return ONLY;
            if(saved==HYBRID&&new SettingsRepository(context).routingMode()==RoutingSettings.Mode.GLOBAL)return COMBINED;
            return saved;
        }
        catch(IllegalArgumentException|ClassCastException invalid){return VPN;}
    }
    void save(Context context){
        ByeDpiCatalog.prefs(context).edit().putString("connection_mode",name()).putBoolean("combined",this==COMBINED).apply();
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
