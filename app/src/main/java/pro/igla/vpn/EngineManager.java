package pro.igla.vpn;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.*;
import java.util.function.BooleanSupplier;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/** Selection never changes an in-flight session: candidates carry the compiled
 * config and exact adapter. The service exclusively owns the active session. */
final class EngineManager {
    static final String AUTO="Оба", XRAY="Xray", SING="sing-box", HEV="HEV";
    static String label(String mode){return AUTO.equals(mode)?"Авто":mode;}
    static final class Candidate {
        final VpnEngine engine;
        final String config;
        Candidate(VpnEngine engine,String config) { this.engine=engine; this.config=config; }
    }
    private final List<VpnEngine> engines;
    private final Context context;
    private final SharedPreferences prefs;
    private final ServerDatabase trustPrefs;
    EngineManager(Context context) {
        this.context=context.getApplicationContext();
        engines=EngineProvider.create(context);
        prefs=context.getSharedPreferences("engine_selection",Context.MODE_PRIVATE);
        trustPrefs=ServerDatabase.get(context);
    }
    boolean dual() { return engines.size()>1; }
    boolean available(String name) {
        if(AUTO.equals(name)) return dual();
        for(VpnEngine e:engines) if(e.name().equals(name)) return true;
        return false;
    }
    String mode() {
        String stored=prefs.getString("mode",AUTO);
        if("Авто".equals(stored)) stored=AUTO;
        return available(stored)?stored:dual()?AUTO:engines.get(0).name();
    }
    String noVpnMode(){
        String saved=prefs.getString("no_vpn_engine_v1",AUTO);
        if("Авто".equals(saved))saved=AUTO;
        return AUTO.equals(saved)||HEV.equals(saved)||XRAY.equals(saved)||SING.equals(saved)?saved:AUTO;
    }
    boolean noVpnAvailable(String mode){
        if(AUTO.equals(mode))return noVpnAvailable(HEV)||available(SING)||available(XRAY);
        return HEV.equals(mode)?HevTunSession.packaged():available(mode);
    }
    void noVpnMode(String mode){
        if(noVpnAvailable(mode))prefs.edit().putString("no_vpn_engine_v1",mode).apply();
    }
    List<String> noVpnCandidates(){
        String mode=noVpnMode();
        List<String> result=new ArrayList<>();
        for(String name:new String[]{HEV,SING,XRAY})
            if((AUTO.equals(mode)||name.equals(mode))&&noVpnAvailable(name))result.add(name);
        return result;
    }
    void mode(String mode) { if(available(mode)) prefs.edit().putString("mode",mode).apply(); }
    static boolean permits(String mode,String engine) { return AUTO.equals(mode)||engine.equals(mode); }
    String name() { return dual() ? "Xray + sing-box" : engines.get(0).name(); }
    String versions() {
        StringBuilder out=new StringBuilder();
        for(VpnEngine e:engines) {
            if(out.length()>0) out.append("\n");
            out.append(e.name());
            try { out.append(" ").append(e.version()); } catch (LinkageError failure) { out.append(" · JNI недоступен"); }
        }
        return out.toString();
    }
    private String key(Profile p) {
        try {
            byte[] hash=MessageDigest.getInstance("SHA-256").digest(p.raw.getBytes(StandardCharsets.UTF_8));
            return "last_"+android.util.Base64.encodeToString(hash,android.util.Base64.NO_WRAP);
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    void remember(Profile p,VpnEngine engine) { if(dual()) prefs.edit().putString(key(p),engine.name()).apply(); }
    List<Candidate> candidates(Profile p) { return candidates(p,mode()); }
    List<Candidate> candidates(Profile p,String selectedMode) {
        return collectCandidates(p,selectedMode,null);
    }
    private List<Candidate> collectCandidates(Profile p,String selectedMode,List<String> rejected) {
        return collectCandidates(p,selectedMode,rejected,new TransportFields());
    }
    private List<Candidate> collectCandidates(Profile p,String selectedMode,List<String> rejected,TransportFields fields) {
        List<Candidate> valid=new ArrayList<>();
        if(!available(selectedMode))return valid;
        for(VpnEngine e:engines) {
            if(!permits(selectedMode,e.name()))continue;
            if(!e.protocols().contains(p.protocol)){
                if(rejected!=null)rejected.add(e.name()+" · протокол не поддерживается");
                continue;
            }
            try { valid.add(new Candidate(e,ProtocolQaTrust.configure(context,p,e,compileVerified(e,p,true,rejected!=null,fields)))); }
            catch (XrayConfig.InvalidProfile invalid) {
                if(rejected!=null)rejected.add(e.name()+" · "+invalid.getMessage());
            }
        }
        String priority=selectedMode;
        if(AUTO.equals(priority)) priority=prefs.getString(key(p),"ss".equals(p.protocol)?SING:XRAY);
        final String first=priority;
        valid.sort(Comparator.comparingInt(c->first.equals(c.engine.name())?0:1));
        return valid;
    }
    static final class ScanSelection {
        final List<Candidate> candidates;
        final String diagnostic;
        final boolean fallback;
        ScanSelection(List<Candidate> candidates,List<String> rejected,boolean fallback){
            this.candidates=candidates;this.diagnostic=String.join(" · ",rejected);this.fallback=fallback;
        }
    }
    ScanSelection connectSelection(Profile p,String selected){
        List<String> rejected=new ArrayList<>();
        List<Candidate> valid=collectCandidates(p,selected,rejected);
        return new ScanSelection(valid,rejected,false);
    }
    ScanSelection connectSelection(Profile p,String selected,TransportFields fields){
        List<String> rejected=new ArrayList<>();
        List<Candidate> valid=collectCandidates(p,selected,rejected,fields);
        return new ScanSelection(valid,rejected,false);
    }
    /** Batch scan only: avoid dropping a valid profile solely because the selected engine cannot compile it. */
    ScanSelection scanCandidates(Profile p){return scanCandidates(p,new TransportFields());}
    ScanSelection scanCandidates(Profile p,TransportFields fields){
        String selected=mode();
        List<String> rejected=new ArrayList<>();
        List<Candidate> valid=collectCandidates(p,selected,rejected,fields);
        if(!valid.isEmpty()||AUTO.equals(selected)||!dual())return new ScanSelection(valid,rejected,false);
        rejected.clear();
        valid=collectCandidates(p,AUTO,rejected,fields);
        return new ScanSelection(valid,rejected,!valid.isEmpty());
    }
    /** Display-only compilation: expose the reason instead of silently dropping a failed candidate. */
    String compileForDisplay(Profile p,String selectedEngine) throws XrayConfig.InvalidProfile {
        for(VpnEngine e:engines){
            if(!e.name().equals(selectedEngine))continue;
            if(!e.protocols().contains(p.protocol))
                throw new XrayConfig.InvalidProfile("Протокол "+p.protocol.toUpperCase(Locale.ROOT)+" не поддерживается ядром "+selectedEngine);
            return ProtocolQaTrust.configure(context,p,e,hy2Trust(p).apply(
                    e.compile(TransportCompatibility.verifiedHysteria2(p),true),e.usesHostTun()));
        }
        throw new XrayConfig.InvalidProfile("Ядро "+selectedEngine+" отсутствует в сборке");
    }
    private static String adaptationKey(Profile p){return "transport_adaptation_v1_"+ProfileList.identity(p);}
    private org.json.JSONObject transportConsent(Profile p,ConnectionSettings options){
        try{
            org.json.JSONObject saved=new org.json.JSONObject(trustPrefs.getString(adaptationKey(p),"{}"));
            return options.transportSignature().equals(saved.optString("signature"))?saved:new org.json.JSONObject();
        }catch(Exception invalid){return new org.json.JSONObject();}
    }
    int allowedOmissions(Profile p,ConnectionSettings options,String engine){
        int mask=transportConsent(p,options).optInt(engine,0);
        return mask&ConnectionSettings.ALL_OPTIONAL&options.optionalMask();
    }
    boolean hasTransportConsent(Profile p){return trustPrefs.contains(adaptationKey(p));}
    boolean clearTransportConsent(Profile p){return trustPrefs.edit().remove(adaptationKey(p)).commit();}
    boolean saveTransportConsent(Profile p,ConnectionSettings options,Map<String,Integer> omissions){
        if(omissions.isEmpty())return false;
        try{
            org.json.JSONObject saved=transportConsent(p,options).put("signature",options.transportSignature());
            for(Map.Entry<String,Integer> item:omissions.entrySet()){
                int mask=item.getValue();
                if(!available(item.getKey())||AUTO.equals(item.getKey())||mask==0||(mask&~options.optionalMask())!=0)return false;
                saved.put(item.getKey(),allowedOmissions(p,options,item.getKey())|mask);
            }
            return trustPrefs.edit().putString(adaptationKey(p),saved.toString()).commit();
        }catch(Exception invalid){return false;}
    }
    static final class TransportPreview {
        final Map<String,Integer> omissions=new LinkedHashMap<>();boolean hasUsable;
    }
    TransportPreview transportPreview(Profile p,String mode,ConnectionSettings options,RoutingSettings routing,DnsSettings dns){
        TransportPreview preview=new TransportPreview();
        for(Candidate c:connectSelection(p,mode,new ProfileCatalog(context).transportFields(new ProfileCatalog(context).serverTransport(p))).candidates){
            if(!routing.supports(c.engine.usesHostTun())||!dns.supports(c.engine.usesHostTun()))continue;
            try{
                ConnectionSettings.Adapted result=ConnectionSettings.previewCompatible(c.config,c.engine.usesHostTun(),options);
                int unapproved=result.omitted&~allowedOmissions(p,options,c.engine.name());
                if(unapproved==0)preview.hasUsable=true;else preview.omissions.put(c.engine.name(),unapproved);
            }catch(Exception invalid){/* other incompatible settings remain strict */}
        }
        return preview;
    }
    ConnectionSettings.Adapted compileOutboundWithConsent(Profile p,VpnEngine engine,String base,ConnectionSettings options)
            throws org.json.JSONException,XrayConfig.InvalidProfile {
        try{return new ConnectionSettings.Adapted(ConnectionSettings.compileOutbound(base,engine.usesHostTun(),options),0);}
        catch(XrayConfig.InvalidProfile strict){
            int allowed=allowedOmissions(p,options,engine.name());
            if(allowed==0)throw strict;
            ConnectionSettings.Adapted adapted=ConnectionSettings.previewCompatible(base,engine.usesHostTun(),options);
            if((adapted.omitted&~allowed)!=0)throw strict;
            return adapted;
        }
    }
    Hy2TlsPolicy hy2Trust(Profile p){return Hy2TlsPolicy.readStored(trustPrefs,p);}
    String hy2Notice(Profile p){return hy2Trust(p).notice(p);}
    String compileVerified(VpnEngine engine,Profile p,boolean tunnel) throws XrayConfig.InvalidProfile {
        return compileVerified(engine,p,tunnel,true);
    }
    private String compileVerified(VpnEngine engine,Profile p,boolean tunnel,boolean journal) throws XrayConfig.InvalidProfile {
        return compileVerified(engine,p,tunnel,journal,new TransportFields());
    }
    String compileVerified(VpnEngine engine,Profile p,boolean tunnel,TransportFields fields) throws XrayConfig.InvalidProfile {
        return compileVerified(engine,p,tunnel,true,fields);
    }
    private String compileVerified(VpnEngine engine,Profile p,boolean tunnel,boolean journal,TransportFields fields) throws XrayConfig.InvalidProfile {
        Profile effective;
        try{effective=fields.merge(p);}catch(RuntimeException invalid){throw new XrayConfig.InvalidProfile("Некорректные параметры пресета транспорта");}
        Profile verified=TransportCompatibility.verifiedHysteria2(effective);
        String base;
        try{base=engine.compile(verified,tunnel);}
        catch(XrayConfig.InvalidProfile strict){
            if(!XRAY.equals(engine.name())&&!SING.equals(engine.name()))throw strict;
            ProfileCompatibility.Retry retry=ProfileCompatibility.prepare(verified,XRAY.equals(engine.name()));
            if(retry==null)throw strict;
            // Only one retry, on an ephemeral copy. A failed retry cannot
            // become a valid candidate or modify the original profile.
            try{base=engine.compile(retry.profile,tunnel);}
            catch(XrayConfig.InvalidProfile remaining){
                if(journal)journalOmissions(engine,retry,false);
                throw remaining;
            }
            if(journal)journalOmissions(engine,retry,true);
        }
        return hy2Trust(p).apply(base,engine.usesHostTun());
    }
    private void journalOmissions(VpnEngine engine,ProfileCompatibility.Retry retry,boolean compiled){
        if(!(context instanceof IglaApp))return;
        IglaApp app=(IglaApp)context;
        String message=engine.name()+" · "+(compiled?"Необязательные параметры исключены: ":"Повтор без необязательных параметров отклонён: ")
                +String.join(", ",retry.omitted)+" · исходный профиль сохранён"
                +(compiled?" · трафик ещё не проверен":"");
        app.main.post(()->app.error(message));
    }
    Candidate hy2InsecureCandidate(Profile p){
        if(!Hy2TlsPolicy.permitsTrustOffer(p)||!Hy2TlsPolicy.DEFAULT.equals(hy2Trust(p).mode))return null;
        for(VpnEngine e:engines)if(SING.equals(e.name())&&e.protocols().contains(p.protocol)){
            try{return new Candidate(e,Hy2TlsPolicy.of(Hy2TlsPolicy.INSECURE,"").apply(compileVerified(e,p,true),e.usesHostTun()));}
            catch(XrayConfig.InvalidProfile invalid){return null;}
        }
        return null;
    }
    boolean supportsProbe() { for(VpnEngine e:engines) if(e.supportsProbe()) return true; return false; }
    // Legacy fast auto-pick is only a preliminary Xray outbound probe. Real
    // connect always uses the complete ordered list and verifies its session.
    Checks.Result probe(Profile profile,BooleanSupplier cancelled) throws Exception {
        for(Candidate c:candidates(profile)) if(c.engine.supportsProbe()) return probeWithTrust(c.engine,profile,cancelled);
        return new Checks.Result(-1,"Нет совместимого автономного теста",false);
    }
    Checks.Result probeWithTrust(VpnEngine engine,Profile p,BooleanSupplier cancelled) throws Exception {
        String config=compileVerified(engine,p,false);
        return Checks.run(url->engine.probe(config,url),cancelled);
    }
    static Checks.Result probe(VpnEngine engine,Profile p,BooleanSupplier cancelled) throws Exception {
        String config=engine.compile(TransportCompatibility.verifiedHysteria2(p),false);
        return Checks.run(url->engine.probe(config,url),cancelled);
    }
}


