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
    static final String AUTO="Оба", XRAY="Xray", SING="sing-box";
    static final class Candidate {
        final VpnEngine engine;
        final String config;
        Candidate(VpnEngine engine,String config) { this.engine=engine; this.config=config; }
    }
    private final List<VpnEngine> engines;
    private final Context context;
    private final SharedPreferences prefs, trustPrefs;
    EngineManager(Context context) {
        this.context=context.getApplicationContext();
        engines=EngineProvider.create(context);
        prefs=context.getSharedPreferences("engine_selection",Context.MODE_PRIVATE);
        trustPrefs=context.getSharedPreferences("servers",Context.MODE_PRIVATE);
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
        List<Candidate> valid=new ArrayList<>();
        if(!available(selectedMode))return valid;
        for(VpnEngine e:engines) {
            if(!permits(selectedMode,e.name()))continue;
            if(!e.protocols().contains(p.protocol)){
                if(rejected!=null)rejected.add(e.name()+" · протокол не поддерживается");
                continue;
            }
            try { valid.add(new Candidate(e,ProtocolQaTrust.configure(context,p,e,compileVerified(e,p,true)))); }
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
    /** Batch scan only: avoid dropping a valid profile solely because the selected engine cannot compile it. */
    ScanSelection scanCandidates(Profile p){
        String selected=mode();
        List<String> rejected=new ArrayList<>();
        List<Candidate> valid=collectCandidates(p,selected,rejected);
        if(!valid.isEmpty()||AUTO.equals(selected)||!dual())return new ScanSelection(valid,rejected,false);
        rejected.clear();
        valid=collectCandidates(p,AUTO,rejected);
        return new ScanSelection(valid,rejected,!valid.isEmpty());
    }
    /** Display-only compilation: expose the reason instead of silently dropping a failed candidate. */
    String compileForDisplay(Profile p,String selectedEngine) throws XrayConfig.InvalidProfile {
        for(VpnEngine e:engines){
            if(!e.name().equals(selectedEngine))continue;
            if(!e.protocols().contains(p.protocol))
                throw new XrayConfig.InvalidProfile("Протокол "+p.protocol.toUpperCase(Locale.ROOT)+" не поддерживается ядром "+selectedEngine);
            return ProtocolQaTrust.configure(context,p,e,compileVerified(e,p,true));
        }
        throw new XrayConfig.InvalidProfile("Ядро "+selectedEngine+" отсутствует в сборке");
    }
    Hy2TlsPolicy hy2Trust(Profile p){return Hy2TlsPolicy.read(trustPrefs,p);}
    String hy2Notice(Profile p){return hy2Trust(p).notice(p);}
    String compileVerified(VpnEngine engine,Profile p,boolean tunnel) throws XrayConfig.InvalidProfile {
        String base=engine.compile(TransportCompatibility.verifiedHysteria2(p),tunnel);
        return hy2Trust(p).apply(base,engine.usesHostTun());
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
