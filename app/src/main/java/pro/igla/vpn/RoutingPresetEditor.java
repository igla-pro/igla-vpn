package pro.igla.vpn;

import java.util.*;
import org.json.*;

/** Preset editor working on the same rules consumed by the existing VPN engines. */
final class RoutingPresetEditor {
    static final RoutingSettings.Mode[] MODES={
        RoutingSettings.Mode.GLOBAL, RoutingSettings.Mode.NO_VPN, RoutingSettings.Mode.CUSTOM,
        RoutingSettings.Mode.COUNTRY_BY_BLOCKED, RoutingSettings.Mode.COUNTRY_IR_BLOCKED,
        RoutingSettings.Mode.COUNTRY_CN_BLOCKED, RoutingSettings.Mode.COUNTRY_MM_BLOCKED,
        RoutingSettings.Mode.COUNTRY_PK_BLOCKED, RoutingSettings.Mode.COUNTRY_RU_BLOCKED,
        RoutingSettings.Mode.COUNTRY_TM_BLOCKED, RoutingSettings.Mode.COUNTRY_TR_BLOCKED
    };
    static RoutingSettings.Mode key(RoutingSettings.Mode mode){
        return CountryRouting.variant(mode,true);
    }
    static boolean editable(RoutingSettings.Mode mode){
        return mode==RoutingSettings.Mode.CUSTOM || mode==RoutingSettings.Mode.WHITELIST ||
            (CountryRouting.isPreset(mode)&&!CountryRouting.isAuto(mode));
    }
    static String label(RoutingSettings.Mode mode){
        if(mode==RoutingSettings.Mode.GLOBAL)return "Весь трафик через VPN";
        if(mode==RoutingSettings.Mode.NO_VPN)return "noVPN / ByeDPI";
        if(mode==RoutingSettings.Mode.CUSTOM)return "Пользовательский";
        // Keep the legacy mode readable without making it selectable as a routing preset.
        if(mode==RoutingSettings.Mode.WHITELIST)return "Прежний режим белых списков";
        if(CountryRouting.isPreset(mode)&&!CountryRouting.isAuto(mode))
            return CountryRouting.label(mode).split(" — ",2)[0];
        return "Прежний пресет";
    }
    static String id(RoutingSettings.Rule rule){return rule.kind.name()+":"+rule.value;}
    static List<RoutingSettings.Rule> entries(RoutingSettings r){
        List<RoutingSettings.Rule> all=new ArrayList<>();
        if(editable(r.mode)){
            if(r.blockAds)for(String site:r.ads)all.add(new RoutingSettings.Rule(RoutingSettings.Action.BLOCK,RoutingSettings.Kind.DOMAIN,site));
            all.addAll(r.editableRules());
            if(r.countryPreset())for(String site:r.sites)
                all.add(new RoutingSettings.Rule(RoutingSettings.Action.PROXY,RoutingSettings.Kind.DOMAIN,site));
        }else if(r.mode!=RoutingSettings.Mode.GLOBAL&&r.mode!=RoutingSettings.Mode.NO_VPN) {
            for(String site:r.sites)all.add(new RoutingSettings.Rule(
                r.mode==RoutingSettings.Mode.EXCLUDED?RoutingSettings.Action.DIRECT:RoutingSettings.Action.PROXY,
                RoutingSettings.Kind.DOMAIN,site));
        }
        all.sort(Comparator.comparingInt(x->x.action.ordinal()));
        LinkedHashMap<String,RoutingSettings.Rule> unique=new LinkedHashMap<>();
        for(RoutingSettings.Rule rule:all)unique.putIfAbsent(id(rule),rule);
        return new ArrayList<>(unique.values());
    }
    static Set<String> blocked(RoutingSettings r){
        Set<String> result=new HashSet<>();
        if(r.countryPreset()&&!CountryRouting.isAuto(r.mode))
            for(RoutingSettings.Rule rule:CountryRouting.rules(key(r.mode)))
                if(rule.action==RoutingSettings.Action.PROXY)result.add(id(rule));
        return result;
    }
    static RoutingSettings fresh(RoutingSettings old,RoutingSettings.Mode mode){
        return fresh(old,mode,RoutingSettings.Action.PROXY);
    }
    static RoutingSettings fresh(RoutingSettings old,RoutingSettings.Mode mode,RoutingSettings.Action destination){
        return fresh(old,mode,destination,null);
    }
    static RoutingSettings fresh(RoutingSettings old,RoutingSettings.Mode mode,RoutingSettings.Action destination,RoutingSettings.Action fallback){
        if(fallback!=null&&fallback!=RoutingSettings.Action.PROXY&&fallback!=RoutingSettings.Action.DIRECT)throw new IllegalArgumentException("Неизвестный маршрут по умолчанию");
        if(destination!=RoutingSettings.Action.PROXY&&destination!=RoutingSettings.Action.BYEDPI)throw new IllegalArgumentException("Неизвестное направление");
        List<RoutingSettings.Rule> list=new ArrayList<>();
        if(CountryRouting.isPreset(mode)){
            for(RoutingSettings.Rule rule:CountryRouting.rules(mode))list.add(rule.action==RoutingSettings.Action.PROXY?
                new RoutingSettings.Rule(destination,rule.kind,rule.value):rule);
            for(RoutingSettings.Rule rule:CountryRouting.rules(CountryRouting.variant(mode,false)))
                if(rule.action==RoutingSettings.Action.DIRECT)list.add(rule);
        }
        return new RoutingSettings(mode,old.apps,Collections.emptyList(),old.packages,list,
            false,Collections.emptyList(),RoutingSettings.DomainStrategy.AS_IS,CountryRouting.isPreset(mode),
            mode==RoutingSettings.Mode.WHITELIST?RoutingSettings.Action.PROXY:
            mode==RoutingSettings.Mode.CUSTOM?(fallback==null?RoutingSettings.Action.DIRECT:fallback):
            editable(mode)?fallback:null);
    }
    static RoutingSettings change(RoutingSettings old,List<RoutingSettings.Rule> rules,RoutingSettings.Action fallback){
        if(!editable(old.mode))throw new IllegalArgumentException("Сначала выберите новый пресет");
        return new RoutingSettings(old.mode,old.apps,Collections.emptyList(),old.packages,rules,
            false,old.blockAds?Collections.emptyList():old.ads,old.domainStrategy,old.countryPreset(),fallback==null?old.fallbackOverride:fallback,old.udpRules);
    }
    static RoutingSettings restore(RoutingSettings saved,RoutingSettings current){
        // App inclusion/exclusion belongs to the VPN session, not a country.
        return new RoutingSettings(saved.mode,current.apps,saved.sites,current.packages,saved.rules,
            saved.blockAds,saved.ads,saved.domainStrategy,saved.countryRulesLoaded,saved.fallbackOverride,saved.udpRules);
    }
}
