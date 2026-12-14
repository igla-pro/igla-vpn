package pro.igla.vpn;
import android.content.Context;
final class SettingsRepository {
    private final android.content.SharedPreferences prefs;
    SettingsRepository(Context context) { prefs=context.getSharedPreferences("igla_settings",Context.MODE_PRIVATE); }
    RoutingSettings routing() {
        String saved=prefs.getString("routing_v1",null);
        if(saved==null) return RoutingSettings.defaults();
        try { return RoutingSettings.deserialize(saved); }
        catch(Exception e) { throw new IllegalArgumentException("Повреждены настройки маршрутизации"); }
    }
    DnsSettings dns() {
        String saved=prefs.getString("dns_v1",null);
        if(saved==null)return DnsSettings.defaults();
        try {return DnsSettings.deserialize(saved);}
        catch(Exception e){throw new IllegalArgumentException("Повреждены настройки DNS");}
    }
    void saveDns(DnsSettings settings) {
        settings.validate(routing());
        try {
            if(!prefs.edit().putString("dns_v1",settings.serialize()).commit())
                throw new IllegalStateException("Не удалось сохранить DNS");
        } catch(org.json.JSONException e){throw new IllegalArgumentException("Некорректные настройки DNS");}
    }
    void saveRouting(RoutingSettings settings) {
        dns().validate(settings);
        try {
            if(!prefs.edit().putString("routing_v1",settings.serialize()).commit())
                throw new IllegalStateException("Не удалось сохранить маршрутизацию");
        } catch(org.json.JSONException e) { throw new IllegalArgumentException("Некорректные настройки"); }
    }
}
