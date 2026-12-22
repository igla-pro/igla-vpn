package pro.igla.vpn;

import java.util.*;
import org.json.*;

/** Preset editor working on the same rules consumed by the existing VPN engines. */
final class RoutingPresetEditor {
    static final RoutingSettings.Mode[] MODES={
        RoutingSettings.Mode.GLOBAL, RoutingSettings.Mode.CUSTOM,
        RoutingSettings.Mode.COUNTRY_BY_BLOCKED, RoutingSettings.Mode.COUNTRY_IR_BLOCKED,
        RoutingSettings.Mode.COUNTRY_CN_BLOCKED, RoutingSettings.Mode.COUNTRY_MM_BLOCKED,
        RoutingSettings.Mode.COUNTRY_PK_BLOCKED, RoutingSettings.Mode.COUNTRY_RU_BLOCKED,
        RoutingSettings.Mode.COUNTRY_TM_BLOCKED, RoutingSettings.Mode.COUNTRY_TR_BLOCKED
    };
    static RoutingSettings.Mode key(RoutingSettings.Mode mode){
        return CountryRouting.variant(mode,true);
    }
    static boolean editable(RoutingSettings.Mode mode){
        return mode==RoutingSettings.Mode.CUSTOM ||
            (CountryRouting.isPreset(mode)&&!CountryRouting.isAuto(mode));
    }
    static String label(RoutingSettings.Mode mode){
        if(mode==RoutingSettings.Mode.GLOBAL)return "Весь трафик через VPN";
        if(mode==RoutingSettings.Mode.CUSTOM)return "Пользовательский";
        if(CountryRouting.isPreset(mode)&&!CountryRouting.isAuto(mode))
            return CountryRouting.label(mode).split(" — ",2)[0];
        return "Прежний пресет";
    }
    static String id(RoutingSettings.Rule rule){return rule.kind.name()+":"+rule.value;}
    static List<RoutingSettings.Rule> entries(RoutingSettings r){
        List<RoutingSettings.Rule> all=new ArrayList<>();
        if(editable(r.mode)){
            all.addAll(r.editableRules());
            if(r.countryPreset())for(String site:r.sites)
                all.add(new RoutingSettings.Rule(RoutingSettings.Action.PROXY,RoutingSettings.Kind.DOMAIN,site));
        }else if(r.mode!=RoutingSettings.Mode.GLOBAL) {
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
        List<RoutingSettings.Rule> list=new ArrayList<>();
        if(CountryRouting.isPreset(mode)){
            list.addAll(CountryRouting.rules(mode));
            for(RoutingSettings.Rule rule:CountryRouting.rules(CountryRouting.variant(mode,false)))
                if(rule.action==RoutingSettings.Action.DIRECT)list.add(rule);
        }
        return new RoutingSettings(mode,old.apps,Collections.emptyList(),old.packages,list,
            false,Collections.emptyList(),RoutingSettings.DomainStrategy.AS_IS,CountryRouting.isPreset(mode));
    }
    static RoutingSettings change(RoutingSettings old,List<RoutingSettings.Rule> rules,RoutingSettings.Action fallback){
        if(!editable(old.mode))throw new IllegalArgumentException("Сначала выберите новый пресет");
        RoutingSettings.Mode mode=old.mode;
        if(fallback!=null){
            if(!old.countryPreset())throw new IllegalArgumentException("В пользовательском пресете остальной трафик пока через VPN");
            mode=CountryRouting.variant(mode,fallback==RoutingSettings.Action.DIRECT);
        }
        return new RoutingSettings(mode,old.apps,Collections.emptyList(),old.packages,rules,
            old.blockAds,old.ads,old.domainStrategy,CountryRouting.isPreset(mode));
    }
    static RoutingSettings restore(RoutingSettings saved,RoutingSettings current){
        // App inclusion/exclusion belongs to the VPN session, not a country.
        return new RoutingSettings(saved.mode,current.apps,saved.sites,current.packages,saved.rules,
            saved.blockAds,saved.ads,saved.domainStrategy,saved.countryRulesLoaded);
    }
}
