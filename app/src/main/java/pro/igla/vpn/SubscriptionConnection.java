package pro.igla.vpn;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.*;

/** One download policy for every saved source and URL import. */
final class SubscriptionConnection {
    enum Mode {
        AUTO("Авто"), DIRECT("Direct (без VPN)"), ACTIVE("Активный VPN"), BACKUP("Резервный VPN");
        final String label; Mode(String label){this.label=label;}
    }
    enum Source {
        BUILTIN("Встроенные"), ALL("Все подписки"), SELECTED("Выбранные подписки");
        final String label; Source(String label){this.label=label;}
    }
    private final SharedPreferences prefs;
    SubscriptionConnection(Context context){prefs=context.getSharedPreferences("igla_settings",Context.MODE_PRIVATE);}
    Mode mode(){try{return Mode.valueOf(prefs.getString("subscription_connection_v1","AUTO"));}catch(IllegalArgumentException e){return Mode.AUTO;}}
    Source source(){try{return Source.valueOf(prefs.getString("subscription_backup_source_v1","BUILTIN"));}catch(IllegalArgumentException e){return Source.BUILTIN;}}
    boolean usesActiveVpn(){return mode()==Mode.AUTO||mode()==Mode.ACTIVE;}
    boolean verifiedOnly(){return prefs.getBoolean("subscription_backup_verified_v1",false);}
    boolean retry(){return prefs.getBoolean("subscription_backup_retry_v1",true);}
    Set<String> selected(){return new HashSet<>(prefs.getStringSet("subscription_backup_selected_v1",Collections.emptySet()));}
    void saveMode(Mode value){prefs.edit().putString("subscription_connection_v1",value.name()).apply();}
    void saveSource(Source value){prefs.edit().putString("subscription_backup_source_v1",value.name()).apply();}
    void saveVerified(boolean value){prefs.edit().putBoolean("subscription_backup_verified_v1",value).apply();}
    void saveRetry(boolean value){prefs.edit().putBoolean("subscription_backup_retry_v1",value).apply();}
    void saveSelected(Set<String> value){prefs.edit().putStringSet("subscription_backup_selected_v1",new HashSet<>(value)).apply();}
    boolean httpsCompatible(SettingsRepository repo){
        return "https".equals(repo.subscriptionMode())||("auto_transport".equals(repo.subscriptionMode())&&repo.subscriptionAutoModes().contains("https"));
    }
}
