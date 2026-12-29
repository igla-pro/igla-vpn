package pro.igla.vpn;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.*;
import org.json.*;

/** Stable IDs let many uses share a profile without copying its settings.
 * Old keys remain on disk for migration/rollback; relay ciphertext retains
 * its original authenticated scope. Never export credentials through names. */
final class ProfileCatalog {
    enum Use {
        VPN("VPN"), DIRECT("noVPN / ByeDPI"), BYEDPI("ByeDPI"), SUBSCRIPTIONS("Загрузка подписок"),
        SCAN("Проверка серверов"), WHITE("Белые списки · пресет");
        final String label;
        Use(String label){this.label=label;}
    }
    enum Kind { DNS, TRANSPORT }
    static final String INHERIT="inherit_vpn";
    private static final String READY="named_profiles_v1";
    private static final String TRANSPORT_DNS_READY="transport_dns_links_v1";
    private static final String DEFAULT_DNS="baseline_dns", DEFAULT_TRANSPORT="baseline_scan";
    private final Context context;
    private final SharedPreferences prefs;
    ProfileCatalog(Context c){
        context=c.getApplicationContext();
        prefs=c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE);
        ensure();
        ensureTransportDns();
    }
    private static String prefix(Kind k){return k==Kind.DNS?"named_dns_":"named_transport_";}
    static String key(Kind kind,String id,String field){return prefix(kind)+id+"_"+field;}
    private static String namesKey(Kind k){return prefix(k)+"names_v1";}
    private static String assignKey(Kind k,Use u){return prefix(k)+"use_"+(u==Use.BYEDPI?Use.DIRECT:u).name();}
    private JSONObject names(Kind k){
        try{return new JSONObject(prefs.getString(namesKey(k),"{}"));}
        catch(JSONException e){throw new IllegalStateException("Повреждён каталог профилей",e);}
    }
    private static DnsSettings decodeDns(String raw,DnsSettings fallback)throws JSONException{
        return raw==null?fallback:DnsSettings.deserialize(raw);
    }
    private static ConnectionSettings decodeTransport(String raw,ConnectionSettings fallback)throws JSONException{
        return raw==null?fallback:ConnectionSettings.deserialize(raw);
    }
    static DnsSettings single(DnsSettings.Source source,String address,DnsSettings.Strategy strategy,boolean fake,String hosts){
        return new DnsSettings(true,false,fake,address,address,strategy,hosts,source,source,address,source!=DnsSettings.Source.AUTO,source);
    }
    static DnsSettings singleFrom(DnsSettings d,Use u){
        DnsSettings.Source source=u==Use.DIRECT?d.directSource:u==Use.BYEDPI?d.byeDpiSource:d.vpnSource;
        DnsSettings.Endpoint ep=u==Use.DIRECT?d.domestic:u==Use.BYEDPI?d.byeDpi:d.remote;
        return single(source,ep.address(),d.strategy,d.fake,d.hostText());
    }
    static DnsSettings aggregate(DnsSettings primary,DnsSettings direct,DnsSettings bye,boolean local){
        return new DnsSettings(primary.enabled,false,!local&&primary.fake,primary.remote.address(),direct.remote.address(),
            primary.strategy,primary.hostText(),direct.vpnSource,bye.vpnSource,bye.remote.address(),primary.vpnCustom,primary.vpnSource);
    }
    private static void copy(SharedPreferences.Editor out,String dest,Object value){
        if(value instanceof String)out.putString(dest,(String)value);
        else if(value instanceof Boolean)out.putBoolean(dest,(Boolean)value);
        else if(value instanceof Integer)out.putInt(dest,(Integer)value);
        else if(value instanceof Long)out.putLong(dest,(Long)value);
        else if(value instanceof Float)out.putFloat(dest,(Float)value);
        else if(value instanceof Set){Set<String> s=new HashSet<>();for(Object v:(Set<?>)value)if(v instanceof String)s.add((String)v);out.putStringSet(dest,s);}
    }
    private void copyLegacy(SharedPreferences.Editor out,String id,String legacyPrefix, String targetPrefix){
        for(Map.Entry<String,?> e:prefs.getAll().entrySet())if(e.getKey().startsWith(legacyPrefix))
            copy(out,key(Kind.TRANSPORT,id,targetPrefix+e.getKey().substring(legacyPrefix.length())),e.getValue());
    }
    private void putEntry(SharedPreferences.Editor e,JSONObject names,Kind kind,String id,String label,String raw)throws JSONException{
        names.put(id,label);e.putString(key(kind,id,kind==Kind.DNS?"value":"connection_v1"),raw);
    }
    private void ensure(){
        synchronized(ProfileCatalog.class){
            if(prefs.getBoolean(READY,false))return;
            try{
                SharedPreferences.Editor e=prefs.edit();
                JSONObject dn=new JSONObject(),tn=new JSONObject();
                DnsSettings v=decodeDns(prefs.getString("dns_v1",null),prefs.contains("connection_v1")?DnsSettings.defaults():DnsSettings.liveDefaults()).livePolicy();
                DnsSettings b=decodeDns(prefs.getString("byedpi_dns_v1",null),v).livePolicy();
                DnsSettings w=decodeDns(prefs.getString("whitelist_dns_v1",null),v).livePolicy();
                ConnectionSettings cv=decodeTransport(prefs.getString("connection_v1",null),prefs.contains("dns_v1")?ConnectionSettings.defaults():ConnectionSettings.liveDefaults());
                ConnectionSettings cb=decodeTransport(prefs.getString("byedpi_connection_v1",null),prefs.contains("connection_v1")?cv:ConnectionSettings.defaults());
                ConnectionSettings cw=decodeTransport(prefs.getString("whitelist_connection_v1",null),cv);
                putEntry(e,dn,Kind.DNS,"vpn","VPN",singleFrom(v,Use.VPN).serialize());
                putEntry(e,dn,Kind.DNS,"direct","noVPN / Direct",singleFrom(v,Use.DIRECT).serialize());
                putEntry(e,dn,Kind.DNS,"byedpi","ByeDPI",singleFrom(b,Use.BYEDPI).serialize());
                boolean oldWhiteLocal=ByeDpiCatalog.prefs(context).getBoolean("whitelist_local_v1",false);
                putEntry(e,dn,Kind.DNS,"white","Белые списки",singleFrom(w,oldWhiteLocal?Use.DIRECT:Use.VPN).serialize());
                String doh=prefs.getString("subscription_ech_doh_v1",cv.echDoh);
                // The legacy ECH resolver belongs to the subscription DNS profile.
                // Ordinary HTTPS historically used network DNS; preserve this
                // default via the transport-specific ECH resolver.
                putEntry(e,dn,Kind.DNS,"subscriptions","Подписки",single(DnsSettings.Source.NETWORK,DnsSettings.DEFAULT_VPN_DNS,DnsSettings.Strategy.AUTO,false,"").serialize());
                putEntry(e,tn,Kind.TRANSPORT,"vpn","VPN",cv.serialize());
                putEntry(e,tn,Kind.TRANSPORT,"direct","noVPN / Direct",ConnectionSettings.defaults().serialize());
                putEntry(e,tn,Kind.TRANSPORT,"byedpi","ByeDPI",cb.serialize());
                putEntry(e,tn,Kind.TRANSPORT,"white","Белые списки",cw.serialize());
                putEntry(e,tn,Kind.TRANSPORT,"subscriptions","Подписки",ConnectionSettings.defaults().serialize());
                String chain=prefs.getString("chain_v1",null);
                if(chain!=null){e.putString(key(Kind.TRANSPORT,"vpn","chain_v1"),chain);e.putString(key(Kind.TRANSPORT,"white","chain_v1"),chain);}
                copyLegacy(e,"vpn","vpn_relay_","vpn_relay_");
                copyLegacy(e,"white","whitelist_relay_","whitelist_relay_");
                copyLegacy(e,"white","whitelist_local_relay_","whitelist_local_relay_");
                copyLegacy(e,"subscriptions","subscription_","subscription_");
                e.putString(key(Kind.TRANSPORT,"subscriptions","subscription_ech_doh_v1"),doh);
                SharedPreferences dpi=ByeDpiCatalog.prefs(context);
                String oldMode=dpi.getString("connection_mode",dpi.getBoolean("combined",false)?"COMBINED":"VPN");
                e.putBoolean(key(Kind.TRANSPORT,"vpn","byedpi_enabled"),dpi.getBoolean("vpn_byedpi_enabled_v1","COMBINED".equals(oldMode)||"HYBRID".equals(oldMode)));
                e.putBoolean(key(Kind.TRANSPORT,"byedpi","byedpi_enabled"),true);
                for(Use u:Use.values()){
                    if(u==Use.BYEDPI)continue;
                    String id=u==Use.SCAN?INHERIT:u==Use.WHITE?"white":u==Use.DIRECT&&("ONLY".equals(oldMode)||"LOCAL_DPI".equals(oldMode))?"byedpi":u.name().toLowerCase(Locale.ROOT);
                    e.putString(assignKey(Kind.DNS,u),id).putString(assignKey(Kind.TRANSPORT,u),id);
                }
                e.putString(namesKey(Kind.DNS),dn.toString()).putString(namesKey(Kind.TRANSPORT),tn.toString());
                // Preserve the previous routing preset and snapshot the legacy
                // whitelist rules as their own editable preset. Never turn a
                // previously remote-VPN session into an unexpected local exit.
                if(dpi.getBoolean("whitelist_enabled_v1",false)){
                    String raw=prefs.getString("routing_v1",null);
                    RoutingSettings old=raw==null?RoutingSettings.defaults():RoutingSettings.deserialize(raw);
                    JSONObject drafts=new JSONObject(prefs.getString("routing_presets_v1","{}"));
                    drafts.put(RoutingPresetEditor.key(old.mode).name(),old.serialize());
                    RoutingSettings white=new RoutingSettings(RoutingSettings.Mode.WHITELIST,old.apps,
                        Collections.emptyList(),old.packages,RoutingPresetEditor.entries(old),false,old.ads,
                        RoutingSettings.DomainStrategy.AS_IS,false,old.mode==RoutingSettings.Mode.GLOBAL?RoutingSettings.Action.PROXY:old.fallback(),old.udpRules);
                    drafts.put(RoutingSettings.Mode.WHITELIST.name(),white.serialize());
                    e.putString("routing_presets_v1",drafts.toString());
                    if(oldWhiteLocal)e.putString("routing_v1",white.serialize());
                }
                // Store strategy references in the existing catalog preference
                // store; named keys are consumed by the preset picker directly.
                SharedPreferences.Editor de=dpi.edit();
                de.putString(presetKey("vpn"),ByeDpiPresets.vpnPreset(dpi))
                    .putString(presetKey("byedpi"),dpi.getString(ByeDpiPresets.CONNECTION,""))
                    .putString(presetKey("direct"),dpi.getString(ByeDpiPresets.CONNECTION,""))
                    .putString(presetKey("subscriptions"),dpi.getString(SubscriptionByeDpi.PRESET,""));
                if(!de.commit())throw new IllegalStateException("Не удалось перенести пресеты ByeDPI");
                if(!e.putBoolean(READY,true).commit())throw new IllegalStateException("Не удалось перенести настройки");
            }catch(JSONException invalid){throw new IllegalStateException("Не удалось перенести настройки",invalid);}
        }
    }
    private String legacyAssignment(Kind kind,Use use){
        return prefs.getString(assignKey(kind,use),use==Use.SCAN?INHERIT:use==Use.WHITE?"white":use==Use.BYEDPI?"direct":use.name().toLowerCase(Locale.ROOT));
    }
    private String legacyId(Kind kind,Use use,JSONObject names){
        String id=legacyAssignment(kind,use);
        if(INHERIT.equals(id))id=legacyAssignment(kind,Use.VPN);
        if(!names.has(id))throw new IllegalStateException("Не найден прежний профиль: "+use.label);
        return id;
    }
    private static String dnsLink(String transport){return key(Kind.TRANSPORT,transport,"dns_id");}
    private String migrationName(JSONObject names,String base,Use use){
        String ending=" · "+use.label;
        String title=base.substring(0,Math.min(base.length(),Math.max(1,80-ending.length()-5)))+ending;
        String result=title;int suffix=2;
        while(true){
            boolean exists=false;
            for(Iterator<String> i=names.keys();i.hasNext();)if(names.optString(i.next()).equalsIgnoreCase(result)){exists=true;break;}
            if(!exists)return result;
            result=title+" "+suffix++;
        }
    }
    private String copyForMigration(SharedPreferences.Editor e,SharedPreferences.Editor dpi,
            JSONObject names,String from,Use use,boolean baseline)throws JSONException{
        String id=UUID.randomUUID().toString();
        names.put(id,migrationName(names,names.getString(from),use));
        if(baseline){
            e.putString(key(Kind.TRANSPORT,id,"connection_v1"),ConnectionSettings.defaults().serialize())
                .putBoolean(key(Kind.TRANSPORT,id,"scan_baseline"),true)
                .putBoolean(key(Kind.TRANSPORT,id,"byedpi_enabled"),byeDpi(from));
        }else{
            String old=key(Kind.TRANSPORT,from,""),dest=key(Kind.TRANSPORT,id,"");
            for(Map.Entry<String,?> entry:prefs.getAll().entrySet())
                if(entry.getKey().startsWith(old))copy(e,dest+entry.getKey().substring(old.length()),entry.getValue());
        }
        dpi.putString(presetKey(id),ByeDpiCatalog.prefs(context).getString(presetKey(from),""));
        return id;
    }
    /** Keep each previous transport+DNS pair. A shared transport with different
     * DNS assignments becomes independent copies; the original IDs/credentials remain. */
    private void ensureTransportDns(){
        synchronized(ProfileCatalog.class){
            if(prefs.getBoolean(TRANSPORT_DNS_READY,false))return;
            try{
                JSONObject dn=names(Kind.DNS),tn=names(Kind.TRANSPORT);
                SharedPreferences.Editor e=prefs.edit(),dpi=ByeDpiCatalog.prefs(context).edit();
                Map<String,String> links=new LinkedHashMap<>(),pairs=new HashMap<>();
                String fallback=legacyId(Kind.DNS,Use.VPN,dn);
                putEntry(e,dn,Kind.DNS,DEFAULT_DNS,"DNS без дополнительных настроек",DnsSettings.defaults().serialize());
                putEntry(e,tn,Kind.TRANSPORT,DEFAULT_TRANSPORT,"Без дополнительных настроек",ConnectionSettings.defaults().serialize());
                e.putBoolean(key(Kind.TRANSPORT,DEFAULT_TRANSPORT,"scan_baseline"),true);
                links.put(DEFAULT_TRANSPORT,DEFAULT_DNS);
                for(Use use:new Use[]{Use.VPN,Use.DIRECT,Use.WHITE,Use.SUBSCRIPTIONS,Use.SCAN}){
                    String oldTransport=legacyId(Kind.TRANSPORT,use,tn),oldDns=legacyId(Kind.DNS,use,dn);
                    boolean scan=use==Use.SCAN;
                    boolean dnsOn=!scan||prefs.getBoolean("scan_use_vpn_dns_v1",true);
                    boolean transportOn=!scan||prefs.getBoolean("scan_use_vpn_transport_v1",true);
                    String wantedDns=dnsOn?oldDns:DEFAULT_DNS;
                    String pair=oldTransport+"|"+wantedDns;
                    String target=pairs.get(pair);
                    if(!transportOn){
                        // Retain the user's old selection (including independent
                        // ByeDPI) but do not activate previously disabled options.
                        target=copyForMigration(e,dpi,tn,oldTransport,use,true);
                    }else if(target==null){
                        target=oldTransport;
                        if(links.containsKey(target)&&!wantedDns.equals(links.get(target)))
                            target=copyForMigration(e,dpi,tn,oldTransport,use,false);
                        pairs.put(pair,target);
                    }
                    links.put(target,wantedDns);
                    boolean inherit=scan&&transportOn&&dnsOn&&INHERIT.equals(legacyAssignment(Kind.TRANSPORT,use))
                        &&INHERIT.equals(legacyAssignment(Kind.DNS,use));
                    e.putString(assignKey(Kind.TRANSPORT,use),inherit?INHERIT:target);
                }
                for(Iterator<String> i=tn.keys();i.hasNext();){
                    String id=i.next();
                    if(!links.containsKey(id))links.put(id,dn.has(id)?id:fallback);
                }
                for(Map.Entry<String,String> link:links.entrySet())e.putString(dnsLink(link.getKey()),link.getValue());
                e.putString(namesKey(Kind.DNS),dn.toString()).putString(namesKey(Kind.TRANSPORT),tn.toString());
                if(!dpi.commit()||!e.putBoolean(TRANSPORT_DNS_READY,true).commit())
                    throw new IllegalStateException("Не удалось перенести DNS транспортных профилей");
            }catch(JSONException invalid){throw new IllegalStateException("Не удалось перенести DNS транспортных профилей",invalid);}
        }
    }
    String dnsId(String transport){
        if(!names(Kind.TRANSPORT).has(transport))throw new IllegalArgumentException("Транспортный профиль не найден");
        String id=prefs.getString(dnsLink(transport),"");
        if(!names(Kind.DNS).has(id))throw new IllegalStateException("DNS транспортного профиля не найден");
        return id;
    }
    void setDnsId(String transport,String dns){
        if(!names(Kind.TRANSPORT).has(transport)||!names(Kind.DNS).has(dns))
            throw new IllegalArgumentException("Профиль не найден");
        if(!prefs.edit().putString(dnsLink(transport),dns).commit())throw new IllegalStateException("Не удалось назначить DNS");
    }
    static final String ROUTING_INHERIT="",ROUTING_OFF="off";
    private static final String ROUTING_PROFILES="named_routing_profiles_v1";
    private static String routingLink(String transport){return key(Kind.TRANSPORT,transport,"routing_id");}
    private JSONObject routingProfiles(){
        try{return new JSONObject(prefs.getString(ROUTING_PROFILES,"{}"));}
        catch(JSONException e){throw new IllegalStateException("Повреждён каталог маршрутизации",e);}
    }
    List<String> routingIds(){
        JSONObject rows=routingProfiles();List<String> ids=new ArrayList<>();
        for(Iterator<String> i=rows.keys();i.hasNext();)ids.add(i.next());
        ids.sort(Comparator.comparing(this::routingLabel,String.CASE_INSENSITIVE_ORDER));return ids;
    }
    List<String> routingSelectableIds(){
        List<String> ids=routingIds();
        for(RoutingSettings.Mode mode:RoutingPresetEditor.MODES)if(mode!=RoutingSettings.Mode.GLOBAL&&mode!=RoutingSettings.Mode.NO_VPN)ids.add("mode:"+mode.name());
        return ids;
    }
    private RoutingSettings.Mode builtinRouting(String id){
        if(!id.startsWith("mode:"))return null;
        for(RoutingSettings.Mode mode:RoutingPresetEditor.MODES)if(mode!=RoutingSettings.Mode.GLOBAL&&mode!=RoutingSettings.Mode.NO_VPN&&id.equals("mode:"+mode.name()))return mode;
        throw new IllegalArgumentException("Неизвестный пресет маршрутизации");
    }
    String routingLabel(String id){
        if(ROUTING_INHERIT.equals(id))return "Не задано";
        if(ROUTING_OFF.equals(id))return "Выключено";
        RoutingSettings.Mode mode=builtinRouting(id);if(mode!=null)return RoutingPresetEditor.label(mode);
        JSONObject row=routingProfiles().optJSONObject(id);return row==null?"Не найдено":row.optString("name");
    }
    String routingId(String transport){return prefs.getString(routingLink(transport),ROUTING_INHERIT);}
    void setRoutingId(String transport,String id){
        if(!names(Kind.TRANSPORT).has(transport)||!ROUTING_INHERIT.equals(id)&&!ROUTING_OFF.equals(id)&&builtinRouting(id)==null&&!routingProfiles().has(id))
            throw new IllegalArgumentException("Пресет маршрутизации не найден");
        if(!prefs.edit().putString(routingLink(transport),id).putBoolean(key(Kind.TRANSPORT,transport,"routing_manual"),true).commit())throw new IllegalStateException("Не удалось назначить маршрутизацию");
    }
    RoutingSettings routingProfile(String id){
        try{
            RoutingSettings.Mode mode=builtinRouting(id);
            if(mode!=null){
                String raw=prefs.getString("routing_v1",null);
                RoutingSettings old=raw==null?RoutingSettings.defaults():RoutingSettings.deserialize(raw);
                if(RoutingPresetEditor.key(old.mode)==mode)return old;
                JSONObject drafts=new JSONObject(prefs.getString("routing_presets_v1","{}"));
                return drafts.has(mode.name())?RoutingSettings.deserialize(drafts.getString(mode.name())):RoutingPresetEditor.fresh(RoutingSettings.defaults(),mode);
            }
            return RoutingSettings.deserialize(routingProfiles().getJSONObject(id).getString("value"));
        }
        catch(Exception e){throw new IllegalArgumentException("Пресет маршрутизации повреждён или удалён",e);}
    }
    String routingIssues(String id){JSONObject row=routingProfiles().optJSONObject(id);return row==null?"":row.optString("issues");}
    private String routingName(JSONObject rows,String raw,String except){
        String name=raw.trim();if(name.isEmpty()||name.length()>80)throw new IllegalArgumentException("Название: 1–80 символов");
        for(Iterator<String> i=rows.keys();i.hasNext();){String id=i.next();if(!id.equals(except)&&rows.optJSONObject(id).optString("name").equalsIgnoreCase(name))
            throw new IllegalArgumentException("Пресет с таким названием уже есть");}
        return name;
    }
    private String uniqueRoutingName(JSONObject rows,String raw){
        String title=raw.substring(0,Math.min(72,raw.length())),candidate=title;int n=2;
        while(true){try{return routingName(rows,candidate,"");}catch(IllegalArgumentException duplicate){candidate=title+" "+n++;}}
    }
    String createRouting(String title,RoutingSettings routing){
        synchronized(ProfileCatalog.class){
            try{JSONObject rows=routingProfiles();String id=UUID.randomUUID().toString();
                rows.put(id,new JSONObject().put("name",routingName(rows,title,"")).put("value",routing.serialize()).put("issues",""));
                if(!prefs.edit().putString(ROUTING_PROFILES,rows.toString()).commit())throw new IllegalStateException("Не удалось создать маршрутизацию");return id;
            }catch(JSONException invalid){throw new IllegalArgumentException("Некорректная маршрутизация",invalid);}
        }
    }
    void saveRoutingProfile(String id,String title,RoutingSettings routing){
        synchronized(ProfileCatalog.class){
            try{JSONObject rows=routingProfiles();JSONObject row=rows.getJSONObject(id);
                row.put("name",routingName(rows,title,id)).put("value",routing.serialize()).put("issues","").put("manual",true);
                if(!prefs.edit().putString(ROUTING_PROFILES,rows.toString()).commit())throw new IllegalStateException("Не удалось сохранить маршрутизацию");
            }catch(JSONException invalid){throw new IllegalArgumentException("Некорректная маршрутизация",invalid);}
        }
    }
    void deleteRouting(String id){
        synchronized(ProfileCatalog.class){
            for(String transport:ids(Kind.TRANSPORT))if(id.equals(routingId(transport)))throw new IllegalArgumentException("Пресет используется транспортом: "+label(Kind.TRANSPORT,transport));
            JSONObject rows=routingProfiles();rows.remove(id);
            if(!prefs.edit().putString(ROUTING_PROFILES,rows.toString()).commit())throw new IllegalStateException("Не удалось удалить маршрутизацию");
        }
    }
    private static int geoHours(SubscriptionMetadata metadata){
        Object value=metadata==null?null:metadata.values.get("routing-geo-update-interval");
        try{return value==null?24:Math.max(0,Math.min(8760,Integer.parseInt(value.toString())));}catch(Exception invalid){return 24;}
    }
    ProviderGeoStore.Source providerGeo(String id){
        JSONObject row=routingProfiles().optJSONObject(id);
        if(row==null)return null;
        String ip=row.optString("geoIpUrl"),site=row.optString("geoSiteUrl");
        if(ip.isEmpty()&&site.isEmpty())return null;
        return new ProviderGeoStore.Source(id,ip,site,row.optInt("geoHours",24),routingProfile(id));
    }
    List<ProviderGeoStore.Source> providerGeoSources(){
        List<ProviderGeoStore.Source> result=new ArrayList<>();
        for(String id:routingIds()){ProviderGeoStore.Source source=providerGeo(id);if(source!=null)result.add(source);}
        return result;
    }
    ProviderGeoStore.Source providerGeoForTransport(String transport){return transport==null?null:providerGeo(routingId(transport));}
    RoutingSettings effectiveRouting(String transport,RoutingSettings global){
        String id=routingId(transport);
        if(ROUTING_INHERIT.equals(id))return global;
        if(ROUTING_OFF.equals(id))return RoutingPresetEditor.restore(RoutingSettings.defaults(),global);
        return RoutingPresetEditor.restore(routingProfile(id),global);
    }
    boolean scanBaseline(String transport){return prefs.getBoolean(key(Kind.TRANSPORT,transport,"scan_baseline"),false);}
    static String presetKey(String id){return "named_transport_preset_"+id;}
    String assignment(Kind kind,Use use){
        return kind==Kind.DNS?dnsId(id(Kind.TRANSPORT,use)):legacyAssignment(kind,use);
    }
    String id(Kind kind,Use use){
        String id=assignment(kind,use);
        if(INHERIT.equals(id))id=assignment(kind,Use.VPN);
        if(!names(kind).has(id))throw new IllegalStateException("Не найден назначенный профиль: "+use.label);
        return id;
    }
    List<String> ids(Kind k){
        JSONObject names=names(k);List<String> values=new ArrayList<>();
        Iterator<String> iter=names.keys();while(iter.hasNext())values.add(iter.next());
        values.sort(Comparator.comparing(id->label(k,id),String.CASE_INSENSITIVE_ORDER));return values;
    }
    String label(Kind k,String id){return INHERIT.equals(id)?"Как VPN":names(k).optString(id,id);}
    private String name(Kind kind,String raw,String except){
        String value=raw.trim();if(value.isEmpty()||value.length()>80)throw new IllegalArgumentException("Название: 1–80 символов");
        for(String id:ids(kind))if(!id.equals(except)&&label(kind,id).equalsIgnoreCase(value))throw new IllegalArgumentException("Профиль с таким названием уже есть");
        return value;
    }
    void assign(Kind kind,Use use,String id){
        if(kind==Kind.DNS){setDnsId(id(Kind.TRANSPORT,use),id);return;}
        if(!(use==Use.SCAN&&INHERIT.equals(id))&&!names(kind).has(id))throw new IllegalArgumentException("Профиль не найден");
        if(!prefs.edit().putString(assignKey(kind,use),id).commit())throw new IllegalStateException("Не удалось назначить профиль");
    }
    String create(Kind kind,String title,String from){
        synchronized(ProfileCatalog.class){
            String id=UUID.randomUUID().toString(),label=name(kind,title,"");
            try{
                JSONObject n=names(kind);n.put(id,label);
                SharedPreferences.Editor e=prefs.edit().putString(namesKey(kind),n.toString());
                if(from!=null){
                    if(!n.has(from))throw new IllegalArgumentException("Исходный профиль не найден");
                    String old=prefix(kind)+from+"_",dest=prefix(kind)+id+"_";
                    for(Map.Entry<String,?> item:prefs.getAll().entrySet())if(item.getKey().startsWith(old))
                        copy(e,dest+item.getKey().substring(old.length()),item.getValue());
                    if(kind==Kind.TRANSPORT&&!ByeDpiCatalog.prefs(context).edit().putString(presetKey(id),ByeDpiCatalog.prefs(context).getString(presetKey(from),"")).commit())
                        throw new IllegalStateException("Не удалось скопировать пресет");
                }else if(kind==Kind.DNS)e.putString(key(kind,id,"value"),single(DnsSettings.Source.AUTO,DnsSettings.DEFAULT_VPN_DNS,DnsSettings.Strategy.AUTO,false,"").serialize());
                else e.putString(key(kind,id,"connection_v1"),ConnectionSettings.defaults().serialize())
                    .putString(dnsLink(id),dnsId(id(Kind.TRANSPORT,Use.VPN)));
                if(!e.commit())throw new IllegalStateException("Не удалось создать профиль");return id;
            }catch(JSONException invalid){throw new IllegalStateException("Не удалось создать профиль",invalid);}
        }
    }
    private String serverAssignment(Profile p){return "server_transport_v1_"+TransportFields.serverKey(p);}
    private String exactServerAssignment(Profile p){return "server_transport_exact_v1_"+ProfileList.identity(p);}
    TransportFields transportFields(String id){return TransportFields.read(prefs.getString(key(Kind.TRANSPORT,id,"server_fields_v1"),"{}"));}
    void saveTransportFields(String id,TransportFields fields){saveTransportFields(id,fields,null);}
    void saveTransportFields(String id,TransportFields fields,ConnectionSettings connection){
        if(!names(Kind.TRANSPORT).has(id))throw new IllegalArgumentException("Пресет не найден");
        fields.validate();
        SharedPreferences.Editor edit=prefs.edit().putString(key(Kind.TRANSPORT,id,"server_fields_v1"),fields.serialize());
        try{if(connection!=null){
            if(!transport(id).echDoh.equals(connection.echDoh))edit.putString(key(Kind.TRANSPORT,id,"subscription_ech_doh_v1"),connection.echDoh);
            edit.putString(key(Kind.TRANSPORT,id,"connection_v1"),connection.serialize());
        }}
        catch(JSONException invalid){throw new IllegalArgumentException("Некорректные настройки транспорта",invalid);}
        if(!edit.commit())throw new IllegalStateException("Не удалось сохранить транспорт");
    }
    /** Reset only this preset. Shared DNS/relay objects and server links remain intact. */
    void resetTransport(String id){
        synchronized(ProfileCatalog.class){
            if(!names(Kind.TRANSPORT).has(id))throw new IllegalArgumentException("Пресет не найден");
            String prefix=key(Kind.TRANSPORT,id,"");
            SharedPreferences.Editor e=prefs.edit();
            boolean baseline=scanBaseline(id);
            for(String k:prefs.getAll().keySet())if(k.startsWith(prefix))e.remove(k);
            try{e.putString(key(Kind.TRANSPORT,id,"connection_v1"),ConnectionSettings.defaults().serialize()).putString(dnsLink(id),DEFAULT_DNS)
                .putBoolean(key(Kind.TRANSPORT,id,"scan_baseline"),baseline);}
            catch(JSONException invalid){throw new IllegalStateException("Не удалось сбросить транспорт",invalid);}
            if(!e.commit())throw new IllegalStateException("Не удалось сбросить транспорт");
            ByeDpiCatalog.prefs(context).edit().remove(presetKey(id)).apply();
        }
    }
    private String importedServerKey(Profile p){return "imported_transport_v1_server_"+ProfileList.identity(p);}
    private String importedCommonKey(String source){return "imported_transport_v1_common_"+source;}
    RoutingOffer subscriptionOffer(String id){
        String raw=prefs.getString(key(Kind.TRANSPORT,id,"provider_offer_v1"),"");
        if(raw.isEmpty())return null;
        try{return RoutingOffer.deserialize(new JSONObject(raw));}catch(Exception invalid){return null;}
    }
    private String uniqueName(Kind kind,String base){
        String title=base;int suffix=2;
        while(true){
            boolean exists=false;
            for(String id:ids(kind))if(label(kind,id).equalsIgnoreCase(title)){exists=true;break;}
            if(!exists)return title;
            title=base+" "+suffix++;
        }
    }
    /** Only values identical on every eligible server are common defaults.
     * Different values and missing fields stay in the original server links. */
    private static TransportFields commonImportedFields(List<Profile> profiles){
        TransportFields common=new TransportFields();
        boolean first=true;
        for(Profile p:profiles){
            if(p.isAwg())continue;
            Map<String,String> values=TransportFields.imported(p);
            if(first){common.values.putAll(values);first=false;}
            else common.values.entrySet().removeIf(e->!e.getValue().equals(values.get(e.getKey())));
            if(common.values.isEmpty())break;
        }
        // A Host/SNI without its explicit CDN mode is not an independent setting.
        if(!common.values.containsKey("cdnMode")&&!common.values.containsKey("cdnHttp")){
            common.values.remove("host");common.values.remove("sni");
        }
        for(String k:new ArrayList<>(common.values.keySet())){
            TransportFields one=new TransportFields();one.values.put(k,common.values.get(k));
            try{one.validate();}catch(IllegalArgumentException invalid){common.values.remove(k);}
        }
        return common;
    }
    /** Source-level defaults remain independent of original links and manually
     * assigned presets. A shared server identity is not reassigned by another subscription. */
    private void importCommonTransport(List<Profile> profiles,String title,String sourceId,RoutingOffer offer,TransportFields fields,boolean routingEnabled,int geoHours){
        String sourceKey=importedCommonKey(sourceId),id=prefs.getString(sourceKey,"");
        String source=title==null?"":title.trim();
        if(source.isEmpty())source=offer==null?"Из подписки":offer.name;
        if(source.length()>72)source=source.substring(0,72);
        String label=source;
        boolean created=!names(Kind.TRANSPORT).has(id);
        if(created)id=UUID.randomUUID().toString();
        String offerKey=key(Kind.TRANSPORT,id,"provider_offer_v1");
        JSONObject existingTransports=names(Kind.TRANSPORT);
        String dnsKey=key(Kind.TRANSPORT,id,"provider_dns_id_v1"),snapshotKey=key(Kind.TRANSPORT,id,"provider_dns_snapshot_v1");
        try{
            SharedPreferences.Editor edit=prefs.edit();
            if(offer!=null)edit.putString(offerKey,offer.serialize().toString());
            if(created){
                JSONObject transports=names(Kind.TRANSPORT);
                putEntry(edit,transports,Kind.TRANSPORT,id,uniqueName(Kind.TRANSPORT,label),ConnectionSettings.defaults().serialize());
                edit.putString(namesKey(Kind.TRANSPORT),transports.toString()).putString(sourceKey,id).putString(dnsLink(id),DEFAULT_DNS);
            }
            String fieldsKey=key(Kind.TRANSPORT,id,"server_fields_v1");
            String fieldsSnapshot=key(Kind.TRANSPORT,id,"provider_fields_snapshot_v1");
            String previousFields=prefs.getString(fieldsKey,"");
            // Update only untouched generated settings. Never overwrite the
            // user's own edits on refresh, including explicit field overrides.
            if(created||previousFields.isEmpty()||previousFields.equals(prefs.getString(fieldsSnapshot,""))){
                String serialized=fields.serialize();
                edit.putString(fieldsKey,serialized).putString(fieldsSnapshot,serialized);
            }
            // Store both VPN and Direct resolvers and Hosts in the named DNS preset.
            String dns=prefs.getString(dnsKey,"");
            if(offer!=null&&offer.hasDns()){
                DnsSettings value=offer.providerDns();
                String serialized=value.serialize();
                if(created||(dns.isEmpty()||DEFAULT_DNS.equals(dns))&&DEFAULT_DNS.equals(dnsId(id))){
                    dns=UUID.randomUUID().toString();
                    JSONObject dnsNames=names(Kind.DNS);
                    putEntry(edit,dnsNames,Kind.DNS,dns,uniqueName(Kind.DNS,source+" · DNS"),serialized);
                    edit.putString(namesKey(Kind.DNS),dnsNames.toString()).putString(dnsLink(id),dns).putString(dnsKey,dns).putString(snapshotKey,serialized);
                }else if(names(Kind.DNS).has(dns)&&dnsId(id).equals(dns)&&
                        dns(dns).serialize().equals(prefs.getString(snapshotKey,""))){
                    edit.putString(key(Kind.DNS,dns,"value"),serialized).putString(snapshotKey,serialized);
                }
            }else if(created)edit.putString(dnsKey,DEFAULT_DNS);
            if(offer!=null){
                JSONObject rows=routingProfiles();
                String providerKey=key(Kind.TRANSPORT,id,"provider_routing_id_v1");
                String snapKey=key(Kind.TRANSPORT,id,"provider_routing_snapshot_v1");
                String priorRoute=prefs.getString(providerKey,""),route=priorRoute;
                JSONObject row=rows.optJSONObject(route);
                boolean newRoute=row==null;
                String serialized=offer.providerRouting().serialize();
                String warning=offer.completeRouting?"":offer.issues;
                boolean untouched=newRoute||!row.optBoolean("manual")&&row.optString("value").equals(prefs.getString(snapKey,""));
                // Keep the last complete active rules if a refresh is incomplete.
                if(untouched&&(newRoute||offer.completeRouting||!row.optString("issues").isEmpty())){
                    if(newRoute){route=UUID.randomUUID().toString();row=new JSONObject().put("name",uniqueRoutingName(rows,source+" · Маршрутизация"));}
                    row.put("value",serialized).put("issues",warning).put("geoIpUrl",offer.geoIpUrl).put("geoSiteUrl",offer.geoSiteUrl).put("geoHours",geoHours);
                    rows.put(route,row);
                    edit.putString(ROUTING_PROFILES,rows.toString()).putString(providerKey,route).putString(snapKey,serialized);
                }
                String existing=routingId(id);
                boolean linkUntouched=!prefs.getBoolean(key(Kind.TRANSPORT,id,"routing_manual"),false)&&(created||!prefs.contains(routingLink(id))||existing.equals(priorRoute)||existing.equals(prefs.getString(key(Kind.TRANSPORT,id,"provider_routing_link_v1"),"__")));
                if(linkUntouched&&offer.completeRouting){
                    String next=routingEnabled?route:ROUTING_OFF;
                    edit.putString(routingLink(id),next).putString(key(Kind.TRANSPORT,id,"provider_routing_link_v1"),next);
                }else if(linkUntouched&&!routingEnabled)edit.putString(routingLink(id),ROUTING_OFF);
            }
            for(Profile p:profiles){
                if(p.isAwg()||hasServerAssignment(p))continue;
                String k=importedServerKey(p),prior=prefs.getString(k,"");
                int separator=prior.indexOf(':');
                boolean priorExists=separator>=0&&existingTransports.has(prior.substring(separator+1));
                if(!priorExists||prior.startsWith(sourceId+":"))edit.putString(k,sourceId+":"+id);
            }
            if(!edit.commit())throw new IllegalStateException("Не удалось сохранить параметры подписки");
        }catch(JSONException invalid){throw new IllegalArgumentException("Некорректные параметры подписки",invalid);}
    }
    String currentVpnTransport(){
        if(context instanceof IglaApp){
            IglaApp app=(IglaApp)context;
            int index=app.state==IglaApp.State.ACTIVE&&app.active>=0?app.active:app.selected;
            if(index>=0&&index<app.profiles.size())return serverTransport(app.profiles.get(index));
        }
        return id(Kind.TRANSPORT,Use.VPN);
    }
    String serverTransport(Profile p){
        if(p==null)return id(Kind.TRANSPORT,Use.VPN);
        String selected=serverAssignmentValue(p);
        if(names(Kind.TRANSPORT).has(selected))return selected;
        if("default".equals(selected))return id(Kind.TRANSPORT,Use.VPN);
        String imported=prefs.getString(importedServerKey(p),"");
        int separator=imported.indexOf(':');
        if(separator>=0){String generated=imported.substring(separator+1);if(names(Kind.TRANSPORT).has(generated))return generated;}

        Map<String,String> fields=TransportFields.imported(p);
        if(!fields.isEmpty()){
            String signature=SubscriptionMetadata.hash(new JSONObject(fields).toString());
            String generated=prefs.getString("imported_transport_v1_"+signature,"");
            if(names(Kind.TRANSPORT).has(generated))return generated;
        }
        return id(Kind.TRANSPORT,Use.VPN);
    }
    void assignServerTransport(Profile p,String id){
        if(!"default".equals(id)&&!names(Kind.TRANSPORT).has(id))throw new IllegalArgumentException("Пресет не найден");
        if(!prefs.edit().putString(serverAssignment(p),id).putString(exactServerAssignment(p),id).commit())throw new IllegalStateException("Не удалось назначить пресет серверу");
    }
    private boolean hasTransportName(String title){
        for(String id:ids(Kind.TRANSPORT))if(label(Kind.TRANSPORT,id).equalsIgnoreCase(title))return true;
        return false;
    }
    String serverAssignmentValue(Profile p){return prefs.getString(exactServerAssignment(p),prefs.getString(serverAssignment(p),""));}
    boolean hasServerAssignment(Profile p){return prefs.contains(exactServerAssignment(p))||prefs.contains(serverAssignment(p));}
    void importServerTransports(List<Profile> profiles,String sourceTitle){importServerTransports(profiles,sourceTitle,"",null);}
    void importServerTransports(List<Profile> profiles,String sourceTitle,String sourceId,SubscriptionMetadata metadata){
        synchronized(ProfileCatalog.class){
            RoutingOffer offer=metadata==null?null:metadata.offer;
            // Named subscription imports always use a stable source ID. Only
            // actual server identities are bound to the generated preset;
            // sourceId is a reuse key, not a routing assignment.
            if(!sourceId.isEmpty()&&sourceTitle!=null&&!sourceTitle.trim().isEmpty()){
                boolean eligible=false,hasFields=false;
                for(Profile p:profiles){
                    if(p.isAwg())continue;
                    eligible=true;
                    if(!TransportFields.imported(p).isEmpty())hasFields=true;
                }
                Map<String,String> declared=metadata==null?Collections.emptyMap():metadata.transportFields;
                if(eligible&&(offer!=null||metadata!=null&&metadata.routingOffered||hasFields||!declared.isEmpty()||names(Kind.TRANSPORT).has(prefs.getString(importedCommonKey(sourceId),"")))){
                    TransportFields fields=commonImportedFields(profiles);
                    // Explicit subscription defaults take priority over inferred
                    // common fields, but never override a server's own values.
                    fields.values.putAll(declared);
                    importCommonTransport(profiles,sourceTitle,sourceId,offer,fields,metadata==null||!Boolean.FALSE.equals(metadata.values.get("routing-enable")),geoHours(metadata));
                }
                return;
            }
            if(offer!=null&&!sourceId.isEmpty()&&!profiles.isEmpty()){
                importCommonTransport(profiles,sourceTitle,sourceId,offer,commonImportedFields(profiles),metadata==null||!Boolean.FALSE.equals(metadata.values.get("routing-enable")),geoHours(metadata));
                return;
            }
            for(Profile p:profiles){
                if(p.isAwg()||hasServerAssignment(p))continue;
                Map<String,String> values=TransportFields.imported(p);
                if(values.isEmpty())continue;
                String signature=SubscriptionMetadata.hash(new JSONObject(values).toString());
                String key="imported_transport_v1_"+signature;
                if(names(Kind.TRANSPORT).has(prefs.getString(key,"")))continue;
                String source=sourceTitle==null?"":sourceTitle.trim();
                if(source.length()>55)source=source.substring(0,55);
                String base=(source.isEmpty()?"Из подписки":source)+" · "+signature.substring(0,8),title=base;int suffix=2;
                while(hasTransportName(title))title=base+" "+suffix++;
                String id=create(Kind.TRANSPORT,title,id(Kind.TRANSPORT,Use.VPN));
                TransportFields fields=new TransportFields();fields.values.putAll(values);
                if(!prefs.edit().putString(ProfileCatalog.key(Kind.TRANSPORT,id,"server_fields_v1"),fields.serialize())
                    .putString(key,id).commit())throw new IllegalStateException("Не удалось сохранить пресет подписки");
            }
        }
    }
    void rename(Kind kind,String id,String title){
        synchronized(ProfileCatalog.class){
            try{JSONObject n=names(kind);if(!n.has(id))throw new IllegalArgumentException("Профиль не найден");
                n.put(id,name(kind,title,id));if(!prefs.edit().putString(namesKey(kind),n.toString()).commit())throw new IllegalStateException("Не удалось переименовать");
            }catch(JSONException e){throw new IllegalStateException("Не удалось переименовать",e);}
        }
    }
    void delete(Kind kind,String id){
        synchronized(ProfileCatalog.class){
            if(kind==Kind.DNS){
                for(String transport:ids(Kind.TRANSPORT))if(id.equals(dnsId(transport)))
                    throw new IllegalArgumentException("DNS используется транспортным пресетом: "+label(Kind.TRANSPORT,transport));
            }else {
                for(Use u:Use.values())if(id.equals(id(kind,u)))throw new IllegalArgumentException("Сначала назначьте другой профиль: "+u.label);
                for(Map.Entry<String,?> entry:prefs.getAll().entrySet())if((entry.getKey().startsWith("server_transport_v1_")||entry.getKey().startsWith("server_transport_exact_v1_"))&&id.equals(entry.getValue()))
                    throw new IllegalArgumentException("Пресет назначен серверу");
            }
            JSONObject n=names(kind);n.remove(id);SharedPreferences.Editor e=prefs.edit().putString(namesKey(kind),n.toString());
            String p=prefix(kind)+id+"_";for(String k:prefs.getAll().keySet())if(k.startsWith(p))e.remove(k);
            if(!e.commit())throw new IllegalStateException("Не удалось удалить профиль");
            if(kind==Kind.TRANSPORT)ByeDpiCatalog.prefs(context).edit().remove(presetKey(id)).apply();
        }
    }
    DnsSettings dns(String id){try{return DnsSettings.deserialize(prefs.getString(key(Kind.DNS,id,"value"),""));}catch(Exception e){throw new IllegalStateException("Повреждён профиль DNS",e);}}
    void saveDns(String id,DnsSettings d){
        try{if(!prefs.edit().putString(key(Kind.DNS,id,"value"),d.serialize()).commit())throw new IllegalStateException("Не удалось сохранить DNS");}
        catch(JSONException e){throw new IllegalArgumentException("Некорректный DNS",e);}
    }
    ConnectionSettings transport(String id){try{return ConnectionSettings.deserialize(prefs.getString(key(Kind.TRANSPORT,id,"connection_v1"),""));}catch(Exception e){throw new IllegalStateException("Повреждён профиль транспорта",e);}}
    boolean byeDpi(String id){return prefs.getBoolean(key(Kind.TRANSPORT,id,"byedpi_enabled"),false);}
    void saveByeDpi(String id,boolean enabled){if(!prefs.edit().putBoolean(key(Kind.TRANSPORT,id,"byedpi_enabled"),enabled).commit())throw new IllegalStateException("Не удалось сохранить ByeDPI");}
    String preset(Use u){return ByeDpiCatalog.prefs(context).getString(presetKey(id(Kind.TRANSPORT,u)),"");}
    static String preset(Context c,Use u){return new ProfileCatalog(c).preset(u);}
    static String relayProfileId(Context c,String scope,String explicitId){
        ProfileCatalog p=new ProfileCatalog(c);
        Use u="subscription".equals(scope)?Use.SUBSCRIPTIONS:"whitelist".equals(scope)?Use.WHITE:
            "whitelist_local".equals(scope)?(ConnectionMode.whitelistEnabled(c)?Use.WHITE:Use.DIRECT):Use.VPN;
        return explicitId==null?p.id(Kind.TRANSPORT,u):explicitId;
    }
    static String relayKey(Context c,String scope,String field,String explicitId){
        return key(Kind.TRANSPORT,relayProfileId(c,scope,explicitId),scope+"_relay_"+field);
    }
    static void clear(Context c){
        SharedPreferences p=c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE);SharedPreferences.Editor e=p.edit().remove(READY).remove(TRANSPORT_DNS_READY);
        for(String k:p.getAll().keySet())if(k.startsWith("named_dns_")||k.startsWith("named_routing_")||k.startsWith("named_transport_")||k.startsWith("server_transport_v1_")||k.startsWith("server_transport_exact_v1_")||k.startsWith("imported_transport_v1_"))e.remove(k);
        if(!e.commit())throw new IllegalStateException("Не удалось сбросить профили");
    }
}
