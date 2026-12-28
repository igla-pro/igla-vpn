package pro.igla.vpn;

import java.net.IDN;
import java.net.InetAddress;
import java.util.*;
import org.json.*;

/** Immutable, versioned, engine-independent routing settings. No arbitrary JSON. */
final class RoutingSettings {
    enum Mode { GLOBAL, SELECTED, EXCLUDED, CUSTOM, WHITELIST, COUNTRY_RU, COUNTRY_CN, COUNTRY_AUTO, COUNTRY_RU_BLOCKED, COUNTRY_IR_BLOCKED, COUNTRY_TM_BLOCKED, COUNTRY_MM_BLOCKED, COUNTRY_BY_BLOCKED, COUNTRY_TR_BLOCKED, COUNTRY_PK_BLOCKED, COUNTRY_CN_BLOCKED, COUNTRY_AUTO_BLOCKED, COUNTRY_IR, COUNTRY_TM, COUNTRY_MM, COUNTRY_BY, COUNTRY_TR, COUNTRY_PK, NO_VPN }
    enum Apps { ALL, INCLUDE, EXCLUDE }
    enum DomainStrategy { AS_IS, IP_IF_NON_MATCH, IP_ON_DEMAND, SING_RESOLVE }
    enum Action { BLOCK, PROXY, BYEDPI, DIRECT }
    enum Kind { DOMAIN, EXACT, IP, PORT, GEOIP, GEOSITE, APP, IP_PORT }
    static final class Rule {
        final Action action; final Kind kind; final String value, strategy;
        Rule(Action action,Kind kind,String value) {this(action,kind,value,"");}
        Rule(Action action,Kind kind,String value,String strategy) {
            this.action=Objects.requireNonNull(action); this.kind=Objects.requireNonNull(kind);
            this.value=normalize(kind,value);
            this.strategy=Objects.requireNonNull(strategy);
            if(!strategy.isEmpty()){
                if(action!=Action.BYEDPI||strategy.length()>1104||strategy.contains("\n")||strategy.contains("\r")||strategy.contains("\t"))throw new IllegalArgumentException("Некорректная стратегия правила");
                if(strategy.startsWith("tcp:"))ByeDpiPresets.resolve(ByeDpiPresets.selected(strategy.substring(4)),kind==Kind.DOMAIN||kind==Kind.EXACT?this.value:"");
                else if(!strategy.matches("udp:(?:[0-9]|1[0-9]|20)"))throw new IllegalArgumentException("Некорректная UDP-стратегия");
                if(strategy.equals("tcp:"))throw new IllegalArgumentException("Пустая стратегия TCP");
            }
        }
    }
    final Mode mode; final Apps apps;
    final Action fallbackOverride;
    final DomainStrategy domainStrategy;
    final List<String> sites, packages;
    final List<Rule> rules,udpRules;
    final boolean blockAds, countryRulesLoaded;
    final List<String> ads;
    RoutingSettings(Mode mode,Apps apps,List<String> sites,List<String> packages,List<Rule> rules,boolean blockAds,List<String> ads) {
        this(mode,apps,sites,packages,rules,blockAds,ads,DomainStrategy.AS_IS);
    }
    RoutingSettings(Mode mode,Apps apps,List<String> sites,List<String> packages,List<Rule> rules,boolean blockAds,List<String> ads,DomainStrategy strategy) {
        this(mode,apps,sites,packages,rules,blockAds,ads,strategy,false);
    }
    RoutingSettings(Mode mode,Apps apps,List<String> sites,List<String> packages,List<Rule> rules,boolean blockAds,List<String> ads,DomainStrategy strategy,boolean countryRulesLoaded) {
        this(mode,apps,sites,packages,rules,blockAds,ads,strategy,countryRulesLoaded,null);
    }
    RoutingSettings(Mode mode,Apps apps,List<String> sites,List<String> packages,List<Rule> rules,boolean blockAds,List<String> ads,DomainStrategy strategy,boolean countryRulesLoaded,Action fallbackOverride) {
        this(mode,apps,sites,packages,rules,blockAds,ads,strategy,countryRulesLoaded,fallbackOverride,Collections.emptyList());
    }
    RoutingSettings(Mode mode,Apps apps,List<String> sites,List<String> packages,List<Rule> rules,boolean blockAds,List<String> ads,DomainStrategy strategy,boolean countryRulesLoaded,Action fallbackOverride,List<Rule> udpRules) {
        if(fallbackOverride!=null&&(mode!=Mode.CUSTOM&&mode!=Mode.WHITELIST&&(!CountryRouting.isPreset(mode)||CountryRouting.isAuto(mode))))
            throw new IllegalArgumentException("Отдельный маршрут по умолчанию требует пользовательский или страновой пресет");
        this.fallbackOverride=fallbackOverride;
        this.mode=Objects.requireNonNull(mode);
        this.countryRulesLoaded=countryRulesLoaded && CountryRouting.isPreset(mode) && !CountryRouting.isAuto(mode); this.apps=Objects.requireNonNull(apps);
        this.domainStrategy=Objects.requireNonNull(strategy);
        // IPIfNonMatch requires an implicit proxy fallback. A direct default
        // would also change unrelated diagnostic traffic, so reject this pair.
        if(strategy==DomainStrategy.IP_IF_NON_MATCH&&(fallback()!=Action.PROXY||mode==Mode.COUNTRY_AUTO_BLOCKED))
            throw new IllegalArgumentException("IPIfNonMatch несовместим с прямым маршрутом по умолчанию");
        this.sites=normalized(Kind.DOMAIN,sites); this.ads=normalized(Kind.DOMAIN,ads);
        if(rules.size()>1000) throw new IllegalArgumentException("Не более 1000 правил");
        for(Rule rule:rules)if(rule.strategy.startsWith("udp:")||rule.kind==Kind.IP_PORT)throw new IllegalArgumentException("UDP-правило задаётся во вкладке UDP");
        this.rules=Collections.unmodifiableList(new ArrayList<>(rules));
        if(ruleText(this.rules).length()>100000)throw new IllegalArgumentException("Список правил слишком большой");
        if(udpRules.size()>1000)throw new IllegalArgumentException("Не более 1000 исключений UDP");
        LinkedHashMap<String,Rule> uniqueUdp=new LinkedHashMap<>();
        for(Rule rule:udpRules){
            if(rule.strategy.startsWith("tcp:"))throw new IllegalArgumentException("Во вкладке UDP требуется UDP-стратегия");
            if(rule.kind==Kind.PORT&&"53".equals(rule.value))throw new IllegalArgumentException("Порт 53 управляется настройками DNS");
            uniqueUdp.put(rule.kind.name()+":"+rule.value,rule);
        }
        this.udpRules=Collections.unmodifiableList(new ArrayList<>(uniqueUdp.values()));
        if(ruleText(this.udpRules).length()>100000)throw new IllegalArgumentException("Список исключений UDP слишком большой");
        Set<String> pkgs=new LinkedHashSet<>();
        for(String p:packages) {
            p=p.trim();
            if(!p.matches("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+") || p.equals("pro.igla.vpn"))
                throw new IllegalArgumentException("Некорректный пакет приложения");
            pkgs.add(p);
        }
        this.packages=Collections.unmodifiableList(new ArrayList<>(pkgs));
        if(mode==Mode.SELECTED&&this.sites.isEmpty()) throw new IllegalArgumentException("Добавьте хотя бы один сайт");
        if(apps==Apps.INCLUDE&&this.packages.isEmpty()) throw new IllegalArgumentException("Выберите хотя бы одно приложение");
        this.blockAds=blockAds;
        if(hasAppRules()&&apps!=Apps.ALL)throw new IllegalArgumentException("Правила приложений требуют включения всех приложений в TUN");
    }
    static RoutingSettings defaults() { return new RoutingSettings(Mode.GLOBAL,Apps.ALL,Collections.emptyList(),Collections.emptyList(),Collections.emptyList(),false,Collections.emptyList()); }
    boolean countryPreset() { return CountryRouting.isPreset(mode); }
    RoutingSettings withCountryMode(Mode next) {
        if(!countryPreset() || !CountryRouting.isPreset(next)) throw new IllegalArgumentException("Не страновой пресет");
        return new RoutingSettings(next,apps,sites,packages,rules,blockAds,ads,domainStrategy,next==mode&&countryRulesLoaded,next==mode?fallbackOverride:null,next==mode?udpRules:Collections.emptyList());
    }
    RoutingSettings loadCountry(Mode next) {
        if(!CountryRouting.isPreset(next)||CountryRouting.isAuto(next))throw new IllegalArgumentException("Не страновые правила");
        return new RoutingSettings(next,apps,sites,packages,CountryRouting.rules(next),blockAds,ads,domainStrategy,true,next==mode?fallbackOverride:null,next==mode?udpRules:Collections.emptyList());
    }
    List<Rule> editableRules() {
        return countryPreset()&&!CountryRouting.isAuto(mode)&&!countryRulesLoaded?CountryRouting.rules(mode):rules;
    }
    boolean customRoutes() { return mode!=Mode.GLOBAL || blockAds || domainStrategy!=DomainStrategy.AS_IS; }
    boolean supports(boolean xray) { if(xray&&hasAppRules()&&!XrayAppRouting.available())return false; return domainStrategy==DomainStrategy.AS_IS || (xray?domainStrategy!=DomainStrategy.SING_RESOLVE:domainStrategy==DomainStrategy.SING_RESOLVE); }
    boolean custom() { return customRoutes() || apps!=Apps.ALL; }
    Action fallback() { if(fallbackOverride!=null)return fallbackOverride;return mode==Mode.NO_VPN||mode==Mode.SELECTED||CountryRouting.isBlockedOnly(mode)?Action.DIRECT:Action.PROXY; }
    boolean usesByeDpi() { return fallback()==Action.BYEDPI||effectiveRules().stream().anyMatch(r->r.action==Action.BYEDPI); }
    RoutingSettings withUdpRules(List<Rule> next){
        if(!RoutingPresetEditor.editable(mode))throw new IllegalArgumentException("Сначала выберите пользовательский или страновой пресет");
        return new RoutingSettings(mode,apps,sites,packages,rules,blockAds,ads,domainStrategy,countryRulesLoaded,fallbackOverride,next);
    }
    List<Rule> activeUdpRules(){
        if(!RoutingPresetEditor.editable(mode))return Collections.emptyList();
        List<Rule> result=new ArrayList<>(udpRules);
        result.sort(Comparator.comparingInt(r->r.action==Action.BLOCK?0:r.kind==Kind.IP_PORT?1:2+r.action.ordinal()));
        return result;
    }
    boolean usesDefaultByeDpi(){return fallback()==Action.BYEDPI||effectiveRules().stream().anyMatch(r->r.action==Action.BYEDPI&&r.strategy.isEmpty());}
    boolean usesDefaultByeDpiUdp(){return activeUdpRules().stream().anyMatch(r->r.action==Action.BYEDPI&&r.strategy.isEmpty())||appRules().stream().anyMatch(r->r.action==Action.BYEDPI);}
    boolean usesByeDpiUdp(){return activeUdpRules().stream().anyMatch(r->r.action==Action.BYEDPI)||appRules().stream().anyMatch(r->r.action==Action.BYEDPI);}
    List<Rule> appRules(){List<Rule> out=new ArrayList<>();if(RoutingPresetEditor.editable(mode))for(Rule r:rules)if(r.kind==Kind.APP)out.add(r);out.sort(Comparator.comparingInt(r->r.action.ordinal()));return out;}
    boolean hasAppRules(){return RoutingPresetEditor.editable(mode)&&(rules.stream().anyMatch(r->r.kind==Kind.APP)||udpRules.stream().anyMatch(r->r.kind==Kind.APP));}
    List<Rule> effectiveRules() {
        List<Rule> all=new ArrayList<>();
        if(blockAds) for(String domain:ads) all.add(new Rule(Action.BLOCK,Kind.DOMAIN,domain));
        if(mode==Mode.CUSTOM||mode==Mode.WHITELIST) all.addAll(rules);
        if(countryPreset()) {
            all.addAll(countryRulesLoaded?rules:CountryRouting.rules(mode));
            for(String domain:sites) all.add(new Rule(Action.PROXY,Kind.DOMAIN,domain));
        }
        if(mode==Mode.SELECTED || mode==Mode.EXCLUDED)
            for(String domain:sites) all.add(new Rule(mode==Mode.SELECTED?Action.PROXY:Action.DIRECT,Kind.DOMAIN,domain));
        all.sort(Comparator.comparingInt(r->r.action==Action.BLOCK?0:countryPreset()&&r.kind==Kind.EXACT?1:2+r.action.ordinal())); // country exact exceptions override broad rules; Block remains first
        return all;
    }
    static List<String> lines(String text) {
        List<String> out=new ArrayList<>();
        if(text.length()>100000) throw new IllegalArgumentException("Список слишком длинный");
        for(String line:text.split("\\r?\\n")) {
            String v=line.trim(); if(!v.isEmpty()&&!v.startsWith("#")) out.add(v);
        }
        return out;
    }
    static List<Rule> parseRules(String text) {
        List<Rule> out=new ArrayList<>();
        for(String line:lines(text)) {
            String[] parts=line.split("\\tstrategy=",2);
            String[] fields=parts[0].split("\\s+",3);
            if(fields.length!=3) throw new IllegalArgumentException("Правило: proxy domain example.org");
            try { out.add(new Rule(Action.valueOf(fields[0].toUpperCase(Locale.ROOT)),Kind.valueOf(fields[1].toUpperCase(Locale.ROOT)),fields[2],parts.length==2?parts[1]:"")); }
            catch(IllegalArgumentException e) { throw new IllegalArgumentException("Некорректное правило (action / kind / value)"); }
        }
        return out;
    }
    String ruleText() { return ruleText(rules); }
    static String ruleText(List<Rule> rules) {
        List<String> out=new ArrayList<>();
        for(Rule r:rules) out.add(r.action.name().toLowerCase(Locale.ROOT)+" "+r.kind.name().toLowerCase(Locale.ROOT)+" "+r.value+(r.strategy.isEmpty()?"":"\tstrategy="+r.strategy));
        return String.join("\n",out);
    }
    static boolean wildcard(Rule rule){return rule.kind==Kind.DOMAIN&&rule.value.startsWith("*.");}
    static String wildcardRegex(String domain){
        // Preserve the legacy single leading wildcard (one or more labels).
        if(domain.startsWith("*.")&&domain.indexOf('*',1)<0)
            return "^([^.]+\\.)+"+domain.substring(2).replace(".","\\.")+"$";
        // Multiple wildcard labels match exactly one label each.
        StringJoiner pattern=new StringJoiner("\\.","^","$");
        for(String label:domain.split("\\."))pattern.add(label.equals("*")?"[^.]+":label);
        return pattern.toString();
    }
    static String xDomain(Rule rule){
        return wildcard(rule)?"regexp:"+wildcardRegex(rule.value):
            (rule.kind==Kind.EXACT?"full:":"domain:")+rule.value;
    }
    static String singDomainKey(Rule rule){
        return wildcard(rule)?"domain_regex":rule.kind==Kind.EXACT?"domain":"domain_suffix";
    }
    static String singDomainValue(Rule rule){return wildcard(rule)?wildcardRegex(rule.value):rule.value;}
    private static List<String> normalized(Kind kind,List<String> items) {
        if(items.size()>1000) throw new IllegalArgumentException("Не более 1000 записей");
        Set<String> out=new LinkedHashSet<>(); for(String item:items) out.add(normalize(kind,item));
        return Collections.unmodifiableList(new ArrayList<>(out));
    }
    static String normalize(Kind kind,String raw) {
        if(kind==Kind.IP_PORT){
            String[] pair=raw.trim().split(":",-1);
            if(pair.length!=2||!pair[0].matches("[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"))
                throw new IllegalArgumentException("Требуется IPv4:порт");
            StringBuilder ip=new StringBuilder();
            for(String octet:pair[0].split("\\.")){
                int n=Integer.parseInt(octet);if(n>255)throw new IllegalArgumentException("Некорректный IPv4");
                if(ip.length()>0)ip.append('.');ip.append(n);
            }
            String port=normalize(Kind.PORT,pair[1]);
            if("53".equals(port))throw new IllegalArgumentException("Порт 53 управляется настройками DNS");
            return ip+":"+port;
        }
        if(kind==Kind.APP){String pkg=raw.trim();
            if(pkg.length()>255||!pkg.matches("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+")||pkg.equals("pro.igla.vpn"))
                throw new IllegalArgumentException("Некорректный пакет приложения");return pkg;}
        String v=raw.trim().toLowerCase(Locale.ROOT);
        if(kind==Kind.DOMAIN||kind==Kind.EXACT) {
            if(v.endsWith("."))v=v.substring(0,v.length()-1);
            boolean wildcard=v.contains("*");
            if(wildcard){
                if(kind==Kind.EXACT||!v.startsWith("*."))
                    throw new IllegalArgumentException("Маска требует типа Домен и начала *.");
                StringJoiner normalized=new StringJoiner(".");
                boolean literal=false;
                for(String label:v.split("\\.",-1)){
                    if(label.equals("*")){normalized.add(label);continue;}
                    String ascii=IDN.toASCII(label,IDN.USE_STD3_ASCII_RULES);
                    if(!ascii.matches("[a-z0-9-]{1,63}"))throw new IllegalArgumentException("Некорректная маска домена");
                    normalized.add(ascii);literal=true;
                }
                v=normalized.toString();
                if(!literal||v.endsWith(".*")||v.length()>253)throw new IllegalArgumentException("Некорректная маска домена");
                return v;
            }
            v=IDN.toASCII(v,IDN.USE_STD3_ASCII_RULES);
            if(v.length()>253||!v.contains(".")||!v.matches("[a-z0-9-]+(?:\\.[a-z0-9-]+)*")||v.matches("[0-9.]+"))
                throw new IllegalArgumentException("Некорректный домен");
            return v;
        }
        if(kind==Kind.GEOIP||kind==Kind.GEOSITE) {
            if(!v.matches("[a-z0-9][a-z0-9-]{0,63}")||!GeoStore.supported(kind,v))
                throw new IllegalArgumentException("Неизвестная геокатегория");
            return v;
        }
        if(kind==Kind.PORT) {
            if(!v.matches("[0-9]{1,5}")) throw new IllegalArgumentException("Некорректный порт");
            int p=Integer.parseInt(v); if(p<1||p>65535) throw new IllegalArgumentException("Некорректный порт");
            return Integer.toString(p);
        }
        String[] p=v.split("/",-1);
        if(p.length>2 || (!p[0].contains(":")&&!p[0].matches("[0-9]{1,3}(?:\\.[0-9]{1,3}){3}")) ||
                (p[0].contains(":")&&!p[0].matches("[0-9a-f:.]+")))
            throw new IllegalArgumentException("Некорректный IP/CIDR");
        try {
            InetAddress ip=InetAddress.getByName(p[0]); int max=ip.getAddress().length*8;
            int prefix=p.length==2?Integer.parseInt(p[1]):max;
            if(prefix<0||prefix>max) throw new IllegalArgumentException("Некорректный CIDR");
            return p[0]+"/"+prefix;
        } catch(Exception e) { throw new IllegalArgumentException("Некорректный IP/CIDR"); }
    }
    private static JSONArray array(List<String> items) { JSONArray a=new JSONArray(); for(String x:items)a.put(x); return a; }
    private static List<String> strings(JSONArray a) throws JSONException {
        List<String> out=new ArrayList<>(); for(int i=0;i<a.length();i++)out.add(a.getString(i)); return out;
    }
    String serialize() throws JSONException {
        return new JSONObject().put("version",1).put("mode",mode.name()).put("apps",apps.name())
            .put("sites",array(sites)).put("packages",array(packages)).put("rules",ruleText())
            .put("blockAds",blockAds).put("ads",array(ads)).put("domainStrategy",domainStrategy.name()).put("countryRulesLoaded",countryRulesLoaded).put("fallback",fallbackOverride==null?"":fallbackOverride.name()).put("udpRules",ruleText(udpRules)).toString();
    }
    static RoutingSettings deserialize(String value) throws JSONException {
        JSONObject j=new JSONObject(value);
        if(j.getInt("version")!=1) throw new JSONException("routing version");
        return new RoutingSettings(Mode.valueOf(j.getString("mode")),Apps.valueOf(j.getString("apps")),
            strings(j.getJSONArray("sites")),strings(j.getJSONArray("packages")),parseRules(j.getString("rules")),
            j.getBoolean("blockAds"),strings(j.getJSONArray("ads")),DomainStrategy.valueOf(j.optString("domainStrategy","AS_IS")),j.optBoolean("countryRulesLoaded",false),
            j.optString("fallback","").isEmpty()?null:Action.valueOf(j.getString("fallback")),parseRules(j.optString("udpRules","")));
    }
}
