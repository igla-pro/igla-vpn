package pro.igla.vpn;

import android.app.Application;
import android.os.Handler;
import android.os.Looper;

import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.text.DateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.SSLException;
import java.util.HashMap;
import java.util.Map;
import java.util.EnumMap;
import java.util.LinkedHashSet;

/** Activity and service share a process. Only the main thread publishes state changes. */
public final class IglaApp extends Application {
    enum State { IDLE, IMPORTING, PERMISSION, STARTING, SWITCHING, ACTIVE, SCANNING, STOPPING }

    private final ExecutorService imports = Executors.newSingleThreadExecutor();
    final Handler main = new Handler(Looper.getMainLooper());
    private final ArrayDeque<String> errors = new ArrayDeque<>();
    private ServerDatabase prefs;
    List<Profile> profiles = Collections.emptyList();
    volatile State state = State.IDLE;
    boolean awgMode,byeDpiMode;
    String actualConnectionMode="";
    boolean byeDpiUdpNoticePending;
    ByeDpiStandalone.Request pendingByeDpi;
    ByeDpiComparison.Request pendingByeDpiComparison;
    UdpRouteEvidence.Request pendingUdpRouteCheck;
    String pendingByeDpiComparisonReport; // main-thread only, consumed after diagnostic service cleanup
    boolean specialVpn(){return awgMode||byeDpiMode;}
    String specialVpnLabel(){return byeDpiMode?(actualConnectionMode.isEmpty()?ConnectionMode.read(this).label:actualConnectionMode):"AmneziaWG";}
    AwgProfile pendingAwg; // memory only, never Intent extras or preferences
    long awgLatency=-1;
    String detail = "VPN отключён";
    Runnable listener;
    int selected;
    int active = -1;
    String activeEngine = "";
    volatile DnsDiagnostics.Snapshot liveDnsSnapshot;
    volatile DnsDiagnostics.Snapshot lastDnsAttempt;
    boolean activeHostTun;
    boolean systemAlwaysOn,systemLockdown;
    boolean speedChecking;
    boolean importing,savingSubscription;
    private List<Profile> pendingDelete;
    private boolean pendingClear;
    final Map<Integer, Long> latency = new HashMap<>();
    private final Map<String,SavedServerTests> savedTests=new HashMap<>();
    private void loadSavedTests(){
        try{
            for(Map.Entry<String,String> row:prefs.readPrefix(SavedServerTests.PREFIX).entrySet()){
                try{savedTests.put(row.getKey().substring(SavedServerTests.PREFIX.length()),SavedServerTests.parse(row.getValue()));}
                catch(Exception invalid){/* A damaged measurement must not invalidate the profile. */}
            }
        }catch(RuntimeException invalid){error("Не удалось прочитать результаты тестов");}
    }
    SavedServerTests savedTests(Profile profile){return savedTests.getOrDefault(ProfileList.identity(profile),SavedServerTests.EMPTY);}
    private void saveTests(Profile profile,SavedServerTests updated){
        if(!NodeType.vpn(profile))return;
        String id=ProfileList.identity(profile);
        if(prefs.edit().putString(SavedServerTests.PREFIX+id,updated.encode()).commit())savedTests.put(id,updated);
        else error("Не удалось сохранить результат теста");
    }
    void recordHttps(int index,long ms){
        if(index<0||index>=profiles.size())return;
        latency.put(index,ms);
        Profile profile=profiles.get(index);
        saveTests(profile,savedTests(profile).https(ms,System.currentTimeMillis()));
    }
    void recordSpeed(int index,double mbps){
        if(index<0||index>=profiles.size())return;
        if(Double.isFinite(mbps)&&mbps>0)connectedSpeeds.put(index,mbps);else connectedSpeeds.remove(index);
        Profile profile=profiles.get(index);
        saveTests(profile,savedTests(profile).speed(mbps,System.currentTimeMillis()));
    }

    private final Map<String,String> connectionErrors=new HashMap<>();
    void recordTcp(Profile p,long ms){
        getSharedPreferences("endpoint_tcp",MODE_PRIVATE).edit().putLong(ProfileList.identity(p),ms).apply();
        saveTests(p,savedTests(p).tcp(ms,System.currentTimeMillis()));
    }
    long tcpLatency(Profile p){
        Long saved=savedTests(p).tcpMs();
        return saved!=null?saved:getSharedPreferences("endpoint_tcp",MODE_PRIVATE).getLong(ProfileList.identity(p),-1);
    }
    void recordConnectionError(Profile p,String error){
        connectionErrors.put(ProfileList.identity(p),error);
        saveTests(p,savedTests(p).error(error,System.currentTimeMillis()));
    }
    String connectionError(Profile p){return connectionErrors.get(ProfileList.identity(p));}

    final Map<Integer, Double> connectedSpeeds = new HashMap<>();
    final Map<Integer, ScanPolicy.Result> scanResults = new HashMap<>();
    String pendingExport; // process-memory only, never stored in a Bundle
    Profile hy2ConnectOffer;
    final java.util.Set<String> hy2ScanFailures=new java.util.LinkedHashSet<>();
    final java.util.Set<String> hy2RetryTargets=new java.util.LinkedHashSet<>();
    boolean hy2ScanOfferReady;
    boolean hy2OfferEligible(Profile p){
        return p!=null&&profiles.contains(p)&&Hy2TlsPolicy.permitsTrustOffer(p)&&engines.available(EngineManager.SING)
            &&Hy2TlsPolicy.DEFAULT.equals(engines.hy2Trust(p).mode);
    }
    List<Profile> takeHy2ScanOffer(){
        List<Profile> result=new java.util.ArrayList<>();
        if(hy2ScanOfferReady)for(Profile p:profiles)
            if(hy2ScanFailures.contains(ProfileList.identity(p))&&hy2OfferEligible(p))result.add(p);
        hy2ScanOfferReady=false;hy2ScanFailures.clear();return result;
    }
    boolean hy2RetryAvailable(){return checkpointCompatible()&&checkpoint!=null;}
    ScanCheckpoint hy2RetryCheckpoint(){return hy2RetryAvailable()?checkpoint:null;}
    boolean modeRestartPending, connectionFailed;
    String pendingSwitchDispatchError; // set only if Android rejects a manual switch dispatch
    String pendingHandoffTarget; // main-thread-only latest requested profile identity
    volatile GatewayAttachedSession attachedSession;
    volatile ActiveSubscriptionProxy subscriptionUpstream;
    volatile ShareGateway shareGateway; // ephemeral LAN session, never persisted
    volatile WireguardExperiment qaWireguard; // only read with the dedicated QA build flag

    private final java.util.Set<String> verifiedIds=new java.util.HashSet<>();
    private ScanCheckpoint checkpoint;
    java.util.Set<String> pendingScanScope;
    String scanSourceId,scanProfileId;
    private boolean checkpointCompatible(){return checkpoint!=null&&checkpoint.compatible(BuildConfig.VERSION_NAME,engines.mode())&&checkpoint.networkMatches(ScanNetwork.current(this))&&checkpoint.settingsMatch(new SettingsRepository(this,SettingsRepository.Scope.VPN).scanSettingsSignature());}
    String checkpointNetwork(){return checkpoint==null?"":checkpoint.network();}
    boolean checkpointNetworkChanged(){return checkpoint!=null&&checkpoint.compatible(BuildConfig.VERSION_NAME,engines.mode())&&!checkpoint.networkMatches(ScanNetwork.current(this));}
    String exportProfiles() { return exportProfiles(false); }
    String exportProfiles(boolean verifiedOnly) {
        if(!verifiedOnly)return ScanPolicy.serialize(profiles);
        List<Profile> good=new java.util.ArrayList<>();if(checkpoint!=null&&!checkpointCompatible())return "";long now=System.currentTimeMillis();for(Profile p:profiles){String id=ProfileList.identity(p);if(checkpoint==null?verifiedIds.contains(id):checkpoint.good(id,now))good.add(p);}
        return ScanPolicy.serialize(good);
    }
    int verifiedCount(){if(checkpoint!=null&&!checkpointCompatible())return 0;long now=System.currentTimeMillis();int n=0;for(int i=0;i<profiles.size();i++){String id=ProfileList.identityAt(profiles,i);if(checkpoint==null?verifiedIds.contains(id):checkpoint.good(id,now))n++;}return n;}
    boolean isVerified(Profile p){
        String id=ProfileList.identity(p);
        return checkpoint==null?verifiedIds.contains(id):checkpointCompatible()&&checkpoint.good(id,System.currentTimeMillis());
    }
    ScanPolicy.Result freshScanResult(int index){
        if(checkpoint==null)return scanResults.get(index);
        if(!checkpointCompatible()||index<0||index>=profiles.size())return null;
        String id=ProfileList.identity(profiles.get(index));
        return checkpoint.fresh(id,System.currentTimeMillis())?checkpoint.entry(id).result:null;
    }
    Map<Integer,ScanPolicy.Result> freshScanResults(){
        Map<Integer,ScanPolicy.Result> result=new HashMap<>();
        if(checkpoint==null)return new HashMap<>(scanResults);
        if(!checkpointCompatible())return result;
        long now=System.currentTimeMillis();
        for(int i=0;i<profiles.size();i++){String id=ProfileList.identityAt(profiles,i);if(checkpoint.fresh(id,now))result.put(i,checkpoint.entry(id).result);}
        return result;
    }
    ScanCheckpoint resumableScan(){
        return checkpoint!=null&&checkpoint.compatible(BuildConfig.VERSION_NAME,engines.mode())&&!profiles.isEmpty()&&(!checkpointCompatible()||checkpoint.count(checkpoint.targets(profiles),System.currentTimeMillis())<checkpoint.targets(profiles).size())?checkpoint:null;
    }
    int checkpointCount(){return checkpointCompatible()?checkpoint.count(checkpoint.targets(profiles),System.currentTimeMillis()):0;}
    boolean checkpointScan(){return checkpoint!=null;}
    int checkpointRemoved(){return checkpoint==null?0:checkpoint.removed();}
    long checkpointBytes(){return checkpoint==null?0:checkpoint.payloadBytes();}
    ScanCheckpoint scanOwner(){return checkpoint;}
    String scanPayloadLabel(){return String.format(java.util.Locale.ROOT,"%.2f МиБ данных теста",checkpointBytes()/1048576.0);}
    void accountInterruptedPayload(ScanCheckpoint owner,long bytes){
        if(bytes==0||owner==null||checkpoint!=owner)return;
        long previous=owner.payloadBytes();
        try{owner.accountBytes(bytes);saveCheckpoint();}
        catch(RuntimeException failure){owner.restoreBytes(previous);error("Не удалось сохранить объём прерванной проверки");return;}
        android.util.Log.i("IglaScan","SCAN_PAYLOAD_INTERRUPTED bytes="+bytes+" total="+owner.payloadBytes());
    }
    private void hydrateCheckpoint(){
        scanResults.clear();latency.clear();verifiedIds.clear();
        for(Map.Entry<Integer,ScanPolicy.Result> item:freshScanResults().entrySet()){
            int i=item.getKey();ScanPolicy.Result r=item.getValue();scanResults.put(i,r);latency.put(i,r.ms);
            if(r.verdict==ScanPolicy.Verdict.GOOD)verifiedIds.add(ProfileList.identityAt(profiles,i));
        }
    }
    void restoreScanCheckpoint(){
        String raw=prefs.getString(ScanCheckpoint.KEY,null);
        if(raw==null){checkpoint=null;return;}
        try{checkpoint=ScanCheckpoint.parse(raw);
            ServerDatabase.Editor migration=prefs.edit();
            Map<String,SavedServerTests> migrated=new HashMap<>();
            for(Profile profile:profiles){
                String id=ProfileList.identity(profile);
                ScanCheckpoint.Entry entry=checkpoint.entry(id);
                SavedServerTests current=savedTests(profile);
                if(entry!=null&&entry.time>current.scanAt){
                    SavedServerTests updated=current.scan(entry.result,entry.time);
                    migration.putString(SavedServerTests.PREFIX+id,updated.encode());migrated.put(id,updated);
                }
            }
            if(!migrated.isEmpty()){if(migration.commit())savedTests.putAll(migrated);else error("Не удалось перенести результаты тестов");}
            checkpoint.retain(profiles,System.currentTimeMillis());hydrateCheckpoint();}
        catch(Exception bad){checkpoint=null;scanResults.clear();latency.clear();verifiedIds.clear();
            prefs.edit().remove(ScanCheckpoint.KEY).remove("verified_ids").commit();error("Сохранённая проверка повреждена");}
    }
    private void discardCheckpoint(){
        if(!prefs.edit().remove(ScanCheckpoint.KEY).remove("verified_ids").commit())throw new IllegalStateException("Не удалось очистить прогресс");
        checkpoint=null;
    }
    private void persistVerified() {
        prefs.edit().putStringSet("verified_ids",new java.util.HashSet<>(verifiedIds)).apply();
    }
    boolean hasBackup() { return !prefs.getString("scan_backup", "").isEmpty(); }
    void restoreBackup() {
        if (state != State.IDLE || importing || !hasBackup()) return;
        try {
            List<Profile> restored = ProfileList.append(ProfileList.append(Collections.emptyList(),Subscription.decode(prefs.getString("scan_backup", ""))),builtinProfiles());
            if(!prefs.edit().putProfiles("profiles",restored).putInt("index", 0)
                    .remove("scan_backup").remove(ScanCheckpoint.KEY).remove("verified_ids").commit())
                throw new IllegalStateException("Не удалось записать восстановление");
            checkpoint=null;profiles = restored; resetGroupOrder(); selected = 0; latency.clear(); scanResults.clear(); connectedSpeeds.clear();
            verifiedIds.clear();
            update(State.IDLE, "Список восстановлен: " + restored.size());
        } catch (RuntimeException e) { fail("Не удалось восстановить список"); }
    }

    private List<String> groupOrder=Collections.emptyList();
    private List<Profile> groupOrderSource;
    // Main-thread only. Do not change actual profile indices.
    List<String> groupOrder() {
        if(groupOrderSource!=profiles) {
            groupOrder=ProfileList.reconcileGroupOrder(groupOrder,ProfileList.names(profiles));
            groupOrderSource=profiles;
            prefs.edit().putString("group_order",new org.json.JSONArray(groupOrder).toString()).apply();
        }
        return groupOrder;
    }
    private void resetGroupOrder() {
        groupOrder=Collections.emptyList();
        groupOrderSource=null;
        prefs.edit().remove("group_order").remove("manual_profile_order").apply();
    }
    private int scanRemoved;
    // Main-thread progress for the current pass. The denominator does not shrink when profiles are pruned.
    private int scanProgressDone,scanProgressTotal;
    int scanProgressDone(){return scanProgressDone;}
    int scanProgressTotal(){return scanProgressTotal;}
    int scanProgressGood(){return checkpoint==null?verifiedIds.size():(int)verifiedIds.stream().filter(checkpoint::includes).count();}
    void retryProgress(int count){scanProgressDone=0;scanProgressTotal=count;refresh();}
    Map<String,ScanPolicy.Result> beginScan(double minimum,long maxPing,boolean throughTun,boolean deleteBad,boolean resume){return beginScan(minimum,maxPing,throughTun,deleteBad,resume,ScanTimeouts.DEFAULT);}
    Map<String,ScanPolicy.Result> beginScan(double minimum,long maxPing,boolean throughTun,boolean deleteBad,boolean resume,ScanTimeouts timeouts){return beginScan(minimum,maxPing,throughTun,deleteBad,resume,timeouts,false);}
    Map<String,ScanPolicy.Result> beginScan(double minimum,long maxPing,boolean throughTun,boolean deleteBad,boolean resume,ScanTimeouts timeouts,boolean byeDpi){
        return beginScan(minimum,maxPing,throughTun,deleteBad,resume,timeouts,byeDpi,null);
    }
    Map<String,ScanPolicy.Result> beginScan(double minimum,long maxPing,boolean throughTun,boolean deleteBad,boolean resume,ScanTimeouts timeouts,boolean byeDpi,java.util.Set<String> scope){
        if(profiles.size()>ScanCheckpoint.MAX_RESULTS)throw new IllegalArgumentException("Слишком много серверов");
        String network=ScanNetwork.current(this);
        if(network.isEmpty())throw new IllegalStateException("Обычная сеть недоступна для проверки");
        try{
            ScanCheckpoint next;
            String settingsSignature=new SettingsRepository(this,SettingsRepository.Scope.VPN).scanSettingsSignature();
            if(resume&&checkpoint!=null&&!checkpoint.settingsMatch(settingsSignature))throw new IllegalArgumentException("Настройки поиска изменились. Начните новую проверку.");
            if(resume){
                if(checkpoint==null||!checkpoint.matches(BuildConfig.VERSION_NAME,engines.mode(),minimum,maxPing,throughTun,deleteBad,timeouts,byeDpi))
                    throw new IllegalArgumentException("Параметры сохранённой проверки изменились");
                next=ScanCheckpoint.parse(checkpoint.serialize());
            }else {
                next=new ScanCheckpoint(BuildConfig.VERSION_NAME,engines.mode(),minimum,maxPing,throughTun,deleteBad,timeouts,byeDpi);
                next.settingsSignature=settingsSignature;
                Set<String> vpnScope=new LinkedHashSet<>();
                for(Profile node:profiles)if(NodeType.vpn(node)&&(scope==null||scope.contains(ProfileList.identity(node))))vpnScope.add(ProfileList.identity(node));
                next.setScope(vpnScope);
                if(next.targets(profiles).isEmpty())throw new IllegalArgumentException("Нет серверов для проверки");
                if(byeDpi)next.byeDpiPreset=ProfileCatalog.preset(this,ProfileCatalog.Use.SCAN);
                ByeDpiPresets.selected(next.byeDpiPreset);
            }
            if(next.removed()>0&&!hasBackup())throw new IllegalStateException("Нет резервной копии проверки");
            long now=System.currentTimeMillis();next.bindNetwork(network);next.retain(profiles,now);
            if(!resume&&checkpointCompatible())next.preserveOutside(checkpoint,now);
            Map<String,ScanPolicy.Result> completed=next.completed(next.targets(profiles),now);
            java.util.Set<String> good=new java.util.HashSet<>();
            for(Map.Entry<String,ScanPolicy.Result> item:next.completed(profiles,now).entrySet())if(item.getValue().verdict==ScanPolicy.Verdict.GOOD)good.add(item.getKey());
            if(!prefs.edit().putString(ScanCheckpoint.KEY,next.serialize()).putStringSet("verified_ids",good).commit())
                throw new IllegalStateException("Не удалось сохранить прогресс");
            checkpoint=next;scanRemoved=next.removed();groupOrder();connectedSpeeds.clear();hydrateCheckpoint();
            scanProgressTotal=next.targets(profiles).size()+scanRemoved;
            scanProgressDone=completed.size()+scanRemoved;
            refresh();
            return completed;
        }catch(org.json.JSONException invalid){throw new IllegalStateException("Повреждённый прогресс",invalid);}
    }
    private void saveCheckpoint(){
        try{if(!prefs.edit().putString(ScanCheckpoint.KEY,checkpoint.serialize()).putStringSet("verified_ids",new java.util.HashSet<>(verifiedIds)).commit())
            throw new IllegalStateException("Не удалось сохранить прогресс");}
        catch(org.json.JSONException e){throw new IllegalStateException("Не удалось сохранить прогресс",e);}
    }

    void scanMeasured(List<Profile> original,int sourceIndex,ScanPolicy.Result result,boolean deleteBad) {
        scanMeasured(original,sourceIndex,result,deleteBad,(sourceIndex+1)+"/"+original.size());
    }
    void scanMeasured(List<Profile> original,int sourceIndex,ScanPolicy.Result result,boolean deleteBad,String progress) {
        scanMeasured(original,sourceIndex,result,deleteBad,progress,false);
    }
    void scanMeasured(List<Profile> original,int sourceIndex,ScanPolicy.Result result,boolean deleteBad,String progress,boolean saveInsecure) {
        if(state!=State.SCANNING || sourceIndex<0 || sourceIndex>=original.size()) return;
        connectionErrors.remove(ProfileList.identity(original.get(sourceIndex)));
        Profile profile=original.get(sourceIndex);
        int index=profiles.indexOf(profile);
        if(index<0) return;
        String id=ProfileList.identity(profile);
        if(checkpoint==null||!checkpoint.includes(id)||checkpoint.deleteBad!=deleteBad)throw new IllegalStateException("Нет контрольной точки");
        if(!checkpoint.networkMatches(ScanNetwork.current(this)))throw new IllegalStateException("Сеть изменилась; результат не сохранён");
        boolean prune=deleteBad&&result.unsuitable()&&!isBuiltinProfile(profile);
        java.util.Set<String> verifiedNext=new java.util.HashSet<>(verifiedIds);
        if(!prune&&result.verdict==ScanPolicy.Verdict.GOOD)verifiedNext.add(id);else verifiedNext.remove(id);
        List<Profile> next=profiles;
        int chosen=selected;
        ServerDatabase.Editor edit=prefs.edit();
        if(saveInsecure){
            if(result.ms<0||!Hy2TlsPolicy.permitsTrustOffer(profile)||!Hy2TlsPolicy.DEFAULT.equals(engines.hy2Trust(profile).mode))throw new IllegalStateException("HY2: TLS-политика изменилась");
            edit.putString(Hy2TlsPolicy.key(profile),Hy2TlsPolicy.of(Hy2TlsPolicy.INSECURE,"").encode());
        }
        if(prune){
            next=new java.util.ArrayList<>(profiles);next.remove(index);
            chosen=ProfileList.afterDelete(selected,index,next.size());
            // The first removal captures the original scan. Later removals
            // merge new imports into that backup, never replace it with the
            // already-filtered list. Missing/corrupt backup blocks deletion.
            List<Profile> backup=original;
            if(checkpoint.removed()>0||hasBackup()){
                String raw=prefs.getString("scan_backup","");
                if(raw.isEmpty())throw new IllegalStateException("Нет резервной копии");
                backup=ProfileList.append(Subscription.decode(raw),original);
            }
            edit.putProfiles("scan_backup",backup)
                .putProfiles("profiles",next).putInt("index",chosen);
        }
        int previousCount=checkpoint.removed();
        long previousBytes=checkpoint.payloadBytes();
        long measuredAt=System.currentTimeMillis();
        SavedServerTests updated=savedTests(profile).scan(result,measuredAt);
        edit.putString(SavedServerTests.PREFIX+id,updated.encode());
        ScanCheckpoint.Entry previous=checkpoint.record(id,result,measuredAt);
        try{
            checkpoint.accountBytes(result.downloadedBytes);
            if(prune)checkpoint.markRemoved(id);
            if(!edit.putString(ScanCheckpoint.KEY,checkpoint.serialize()).putStringSet("verified_ids",verifiedNext).commit())
                throw new IllegalStateException("Не удалось записать проверку");
        }catch(Exception failure){
            checkpoint.rollbackRemoval(id,previous,previousCount);checkpoint.restoreBytes(previousBytes);
            throw new IllegalStateException("Не удалось записать проверку",failure);
        }
        savedTests.put(id,updated);
        verifiedIds.clear();verifiedIds.addAll(verifiedNext);
        scanRemoved=checkpoint.removed();
        if(prune){
            profiles=next;selected=chosen;groupOrder();
            Map<Integer,Long> keptLatency=new HashMap<>();
            for(Map.Entry<Integer,Long> item:latency.entrySet())
                if(item.getKey()!=index)keptLatency.put(item.getKey()>index?item.getKey()-1:item.getKey(),item.getValue());
            latency.clear();latency.putAll(keptLatency);
            Map<Integer,ScanPolicy.Result> keptResults=new HashMap<>();
            for(Map.Entry<Integer,ScanPolicy.Result> item:scanResults.entrySet())
                if(item.getKey()!=index)keptResults.put(item.getKey()>index?item.getKey()-1:item.getKey(),item.getValue());
            scanResults.clear();scanResults.putAll(keptResults);
        }else{
            scanResults.put(index,result);latency.put(index,result.ms);
        }
        scanProgressDone=Math.min(scanProgressTotal,scanProgressDone+1);
        report="Проверено "+progress+" · удалено "+scanRemoved
            +" · для экспорта "+verifiedIds.size()+" · "+scanPayloadLabel();
        refresh();
    }

    void scanFinished(List<Profile> original, List<ScanPolicy.Result> results,boolean deleteBad) {
        if(state!=State.SCANNING || results.size()!=original.size()) return;
        int good=0, bad=0, unknown=0;
        for(ScanPolicy.Result result:results) {
            if(result.verdict==ScanPolicy.Verdict.GOOD) good++;
            else if(result.unsuitable()) bad++;
            else unknown++;
        }
        // Results include removals from this run but not earlier resumed runs.
        // The persisted removal counter is cumulative; avoid counting it twice.
        scanProgressDone=scanProgressTotal;
        update(State.IDLE,"Готово: рабочих "+good+" · удалено "+scanRemoved
            +" · не прошли в этом проходе "+bad+" · не подтверждено "+unknown+" · для экспорта "+verifiedCount()+" · "+scanPayloadLabel());
    }
    private final ExecutorService probes = Executors.newFixedThreadPool(3);
    EngineManager engines;
    private volatile int generation;
    private int scheduled, finished, limit;
    boolean checking, automatic, ready, unconfirmed;
    String report = "";

    void cancelChecks() {
        generation++;
        checking = ready = unconfirmed = false;
        report = "";
    }

    void check(boolean auto) {
        if (!engines.supportsProbe() || profiles.isEmpty()||!NodeType.vpn(profiles.get(selected)) || (state != State.IDLE && state != State.ACTIVE)
                || (engines.dual() && state == State.ACTIVE && !activeHostTun)) return;
        cancelChecks();
        automatic = auto;
        limit = auto ? Math.min(12, (int)profiles.stream().filter(NodeType::vpn).count()) : 1;
        scheduled = finished = 0;
        checking = true;
        int token = generation;
        main.postDelayed(() -> {
            if (token != generation || !checking) return;
            cancelChecks();
            unconfirmed = !auto;
            report = "Нет подключения";
            android.util.Log.i("IglaConnect","legacy probe deadline");
            error(auto ? "Автоподбор · Нет подключения" : tag(selected)+" · Нет подключения");
            refresh();
        }, auto ? 90_000L : 25_000L);
        for (int i = 0; i < Math.min(3, limit); i++) schedule();
        refresh();
    }

    private void schedule() {
        int offset=scheduled++;
        int next=selected;
        while(offset>0){next=(next+1)%profiles.size();if(NodeType.vpn(profiles.get(next)))offset--;}
        final int index=next;
        int token = generation;
        Profile profile = profiles.get(index);
        report = automatic ? "Автоподбор · " + finished + " из " + limit : "Проверка сервера…";
        probes.execute(() -> {
            if (generation != token) return;
            try {
                Checks.Result result = engines.probe(profile, () -> generation != token);
                main.post(() -> checked(token, index, result));
            } catch (Exception | LinkageError e) {
                Checks.Result failure = new Checks.Result(-1, Checks.reason(e), false);
                main.post(() -> checked(token, index, failure));
            }
        });
    }

    String tag(int index) {
        return "#" + (index + 1) + " " + profiles.get(index).protocol.toUpperCase(java.util.Locale.ROOT);
    }

    private void checked(int token, int index, Checks.Result result) {
        if (token != generation) return;
        finished++;
        recordHttps(index,result.ms);
        if (!result.errors.isEmpty()) {
            android.util.Log.i("IglaConnect",tag(index)+" · проверка Xray · "+result.errors);
            if(result.ms<0) error(tag(index)+(result.valid && Checks.isNetworkFailure(result.errors)
                    ?" · Нет подключения":" · проверка Xray\n"+result.errors));
        }
        if (result.ms >= 0) {
            cancelChecks();
            remember(index);
            report = "Доступен · " + result.ms + " мс";
            ready = index != active;
        } else if (finished == limit) {
            checking = false;
            unconfirmed = !automatic && result.valid;
            report = automatic ? "Нет подключения к серверам: " + limit : result.valid && Checks.isNetworkFailure(result.errors)
                    ? "Нет подключения" : result.errors.isEmpty()?"Связь не подтверждена":result.errors;
        } else if (scheduled < limit) schedule();
        else report = "Автоподбор · " + finished + " из " + limit;
        refresh();
    }

    void refresh() {
        if (listener != null) listener.run();
    }

    @Override public void onCreate() {
        super.onCreate();
        Subscription.initIdentity(this);
        if(android.os.Build.VERSION.SDK_INT>=28&&(getProcessName().endsWith(":gateway_phone")||getProcessName().endsWith(":xray_parameter_audit")))return;
        engines = new EngineManager(this);
        prefs = ServerDatabase.get(this);
        loadSavedTests();
        try {
            org.json.JSONArray stored=new org.json.JSONArray(prefs.getString("group_order","[]"));
            List<String> order=new java.util.ArrayList<>();
            for(int i=0;i<stored.length();i++)order.add(stored.getString(i));
            groupOrder=order;
        }catch(org.json.JSONException ignored){}
        verifiedIds.addAll(prefs.getStringSet("verified_ids",Collections.emptySet()));
        try {
            profiles=prefs.loadProfiles();
            selected=profiles.isEmpty()?0:Math.max(0,Math.min(prefs.getInt("index",0),profiles.size()-1));
        }catch(RuntimeException e){error("Не удалось восстановить список серверов");}
        if(BuildConfig.SINGLE_APK_TUN){
            ByeDpiPresets.migrateProfiles(ByeDpiCatalog.prefs(this));
            try{new SettingsRepository(this,SettingsRepository.Scope.BYEDPI).initializeModeProfile();}
            catch(RuntimeException invalid){error("Не удалось сохранить отдельный профиль ByeDPI");}
        }
        migrateTypedSubscriptions();
        initializeBuiltinSubscription();
        if(!profiles.isEmpty()&&!NodeType.vpn(profiles.get(selected)))for(int i=0;i<profiles.size();i++)if(NodeType.vpn(profiles.get(i))){remember(i);break;}
        restoreScanCheckpoint();
        reconcileSubscriptionWork();
        GeoUpdateStore.cleanup(getFilesDir());
        try{GeoUpdateWorker.reconcile(this);ProviderGeoWorker.reconcile(this,false);}catch(Exception unavailable){error("Не удалось настроить обновление геобаз");}
    }

    int alwaysOnProfileIndex(){int i=AlwaysOnPolicy.savedIndex(profiles,prefs.getString("always_on_verified_id",""));return i>=0&&i<profiles.size()&&NodeType.vpn(profiles.get(i))?i:-1;}
    boolean rememberAlwaysOnProfile(Profile profile){
        return NodeType.vpn(profile)&&prefs.edit().putString("always_on_verified_id",ProfileList.identity(profile)).commit();
    }
    void select(int index) {
        if(index<0||index>=profiles.size()||!NodeType.vpn(profiles.get(index)))return;
        cancelChecks();
        remember(index);
        refresh();
    }

    private void remember(int index) {
        selected = index;
        prefs.edit().putInt("index", index).apply();

    }

    void importServers(String input){importServers(input,false);}
    void importServers(String input,boolean clear){runImport(input,null,false,null,clear);}
    void registerSubscription(String input){registerSubscription(input,false);}
    void registerSubscription(String input,boolean clear){runImport(input,null,true,null,clear);}
    void refreshSubscription(String sourceId){runImport("",sourceId,false,null,false);}
    void autoRefresh(String sourceId,SubscriptionRefreshWorker.Ticket ticket){runImport("",sourceId,false,ticket,false);}
    private static void finishAuto(SubscriptionRefreshWorker.Ticket ticket){if(ticket!=null)ticket.finish();}
    private void reconcileSubscriptionWork(){
        try{SubscriptionRefreshWorker.reconcile(this,subscriptionSources());}
        catch(Exception unavailable){error("Не удалось настроить автообновление подписок");}
    }
    boolean configureSubscriptionSource(String id,int hours,boolean wifi,boolean consent){
        if(importing||checking||speedChecking||state!=State.IDLE)return false;
        try{
            java.util.List<SubscriptionSources.Entry> entries=subscriptionSources();
            SubscriptionSources.Entry entry=SubscriptionSources.find(entries,id);
            if(entry==null||!entry.hasSource())return false;
            SubscriptionSchedule schedule=entry.schedule.configure(hours,wifi,consent,entry.updatedAt,System.currentTimeMillis());
            if(!prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(entries,entry.withSchedule(schedule),null)).commit())return false;
            reconcileSubscriptionWork();refresh();return true;
        }catch(Exception invalid){return false;}
    }
    List<Integer> searchProfiles(List<Profile> snapshot,String source,String category,boolean byIp,String protocols,String query){
        if(snapshot!=profiles)return null;
        source=SubscriptionSources.canonicalSource(source);
        List<Integer> found=prefs.search(snapshot,NodeType.view(source)!=null?"":source,category,byIp,protocols,query);
        if(found!=null){NodeType type=subscriptionType(source);found.removeIf(i->NodeType.category(snapshot.get(i))!=type);}
        return found;
    }
    org.json.JSONObject subscriptionAnnouncement(String id){
        try{org.json.JSONArray all=new org.json.JSONArray(prefs.getString("subscription_receipts_v1","[]"));for(int i=0;i<all.length();i++){org.json.JSONObject e=all.optJSONObject(i);if(e!=null&&id.equals(e.optString("sourceId")))return e.optJSONObject("values");}}catch(Exception ignored){}
        return null;
    }
    String subscriptionRevision(){return prefs.getString(SubscriptionSources.KEY,"[]");}
    java.util.List<SubscriptionSources.Entry> subscriptionSources(){
        try{return SubscriptionSources.read(prefs.getString(SubscriptionSources.KEY,"[]"));}
        catch(Exception e){throw new IllegalArgumentException("Повреждены сохранённые источники");}
    }
    private static final String BUILTIN_PROTECTED_KEY="builtin_protected_ids_v2";
    private volatile String builtinMemberRevision;
    private volatile java.util.Set<String> builtinMemberCache=Collections.emptySet();
    private synchronized java.util.Set<String> builtinMembers(){
        String raw=subscriptionRevision();
        if(!raw.equals(builtinMemberRevision)){
            SubscriptionSources.Entry entry=SubscriptionSources.find(subscriptionSources(),SubscriptionSources.BUILTIN_ID);
            builtinMemberCache=prefs.getStringSet(BUILTIN_PROTECTED_KEY,entry==null?Collections.emptySet():entry.members);
            builtinMemberRevision=raw;
        }
        return builtinMemberCache;
    }
    boolean isBuiltinProfile(Profile profile){
        return profile!=null&&builtinMembers().contains(ProfileList.identity(profile));
    }
    private List<Profile> builtinProfiles(){
        List<Profile> result=new java.util.ArrayList<>();
        java.util.Set<String> ids=builtinMembers();
        if(ids.isEmpty())return result;
        List<Profile> snapshot=profiles;
        for(int i=0;i<snapshot.size();i++)if(ids.contains(ProfileList.identityAt(snapshot,i)))result.add(snapshot.get(i));
        return result;
    }
    private void initializeBuiltinSubscription(){
        try(java.io.InputStream in=getAssets().open("builtin_servers.json")){
            String raw=ServerImportPolicy.read(in),signature=SubscriptionMetadata.hash(raw);
            List<SubscriptionSources.Entry> entries=subscriptionSources();
            String id=SubscriptionSources.BUILTIN_ID;
            SubscriptionSources.Entry old=SubscriptionSources.find(entries,id);
            if(old!=null&&signature.equals(prefs.getString("builtin_asset_v1","")))return;
            org.json.JSONObject asset=new org.json.JSONObject(raw);
            String url=asset.optString("url","").trim(),cipher="";
            if(!url.isEmpty()){Subscription.validateUrl(url);cipher=SubscriptionVault.seal(id,url);}
            org.json.JSONArray array=asset.getJSONArray("servers");
            List<Profile> seed=new java.util.ArrayList<>();
            for(int i=0;i<array.length();i++){
                Object item=array.get(i);
                String body=item instanceof String?(String)item:item.toString();
                seed.addAll(Subscription.decodeResult(body,Collections.emptyMap(),null).profiles);
            }
            java.util.Set<String> members=new java.util.LinkedHashSet<>();
            if(old!=null)members.addAll(old.members);
            Set<String> protectedIds=new LinkedHashSet<>(builtinMembers());
            for(Profile p:seed){String member=ProfileList.identity(p);members.add(member);protectedIds.add(member);}
            Set<String> seen=new LinkedHashSet<>(members);if(old!=null)seen.addAll(old.seen);
            boolean sameSource=old!=null&&old.hasSource()&&!url.isEmpty()&&url.equals(SubscriptionVault.open(id,old.cipher));
            SubscriptionSchedule schedule=url.isEmpty()?SubscriptionSchedule.defaults():
                sameSource&&old.schedule.enabled()?old.schedule:
                new SubscriptionSchedule(SubscriptionSchedule.FOLLOW_PROVIDER,24,false,true,System.currentTimeMillis(),0);
            SubscriptionSources.Entry entry=new SubscriptionSources.Entry(id,cipher,SubscriptionSources.BUILTIN_TITLE,
                seen,members,old==null?0:old.updatedAt,schedule);
            List<Profile> merged=ProfileList.append(profiles,seed);
            ServerDatabase.Editor edit=prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(entries,entry,null))
                .putString("builtin_asset_v1",signature).putStringSet(BUILTIN_PROTECTED_KEY,protectedIds);
            if(merged.size()!=profiles.size())edit.putProfiles("profiles",merged);
            if(!edit.commit())throw new IllegalStateException();
            if(merged.size()!=profiles.size())profiles=merged;
        }catch(Exception invalid){error("Не удалось загрузить встроенные серверы");}
    }
    private void migrateTypedSubscriptions(){
        try{
            List<SubscriptionSources.Entry> old=subscriptionSources(),next=new ArrayList<>();
            Set<String> titles=new HashSet<>();
            for(SubscriptionSources.Entry e:old)titles.add(ProfileList.groupKey(e.title));
            SubscriptionSources.Entry previousBuiltin=SubscriptionSources.find(old,SubscriptionSources.BUILTIN_ID),legacyAdded=SubscriptionSources.find(old,SubscriptionSources.ADDED_PROXY_ID);
            boolean initProtected=!prefs.contains(BUILTIN_PROTECTED_KEY);
            Set<String> protectedIds=prefs.getStringSet(BUILTIN_PROTECTED_KEY,previousBuiltin==null?Collections.emptySet():previousBuiltin.members);
            boolean changed=false;
            for(SubscriptionSources.Entry e:old){
                if(SubscriptionSources.ADDED_PROXY_ID.equals(e.id)){changed=true;continue;}
                if(e.type!=null){
                    NodeType category=NodeType.category(e.type);
                    String title=SubscriptionSources.isBuiltin(e.id)?SubscriptionSources.BUILTIN_TITLE:e.title;
                    if(category!=e.type||!title.equals(e.title)){next.add(new SubscriptionSources.Entry(e.id,e.cipher,title,e.seen,e.members,e.updatedAt,e.schedule,category));changed=true;}
                    else next.add(e);
                    continue;
                }
                changed=true;
                Map<NodeType,Set<String>> members=new EnumMap<>(NodeType.class),seen=new EnumMap<>(NodeType.class);
                for(NodeType t:NodeType.SUBSCRIPTION_TYPES){
                    members.put(t,NodeType.members(profiles,e.members,t));seen.put(t,NodeType.members(profiles,e.seen,t));
                }
                NodeType primary=NodeType.VPN;
                if(!SubscriptionSources.isBuiltin(e.id)&&members.get(primary).isEmpty())
                    for(NodeType t:NodeType.SUBSCRIPTION_TYPES)if(!members.get(t).isEmpty()){primary=t;break;}
                // Preserve historical tombstones whose raw profile is no longer available.
                Set<String> unknown=new LinkedHashSet<>(e.seen);
                for(Set<String> ids:seen.values())unknown.removeAll(ids);
                seen.get(primary).addAll(unknown);
                for(NodeType t:NodeType.SUBSCRIPTION_TYPES){
                    if(t!=primary&&members.get(t).isEmpty()&&seen.get(t).isEmpty())continue;
                    String id=e.id,title=SubscriptionSources.isBuiltin(e.id)?SubscriptionSources.BUILTIN_TITLE:e.title,cipher=e.cipher;
                    if(t!=primary){
                        id=SubscriptionMetadata.hash("typed:"+e.id+":"+t.name());
                        String base=e.title.substring(0,Math.min(76,e.title.length()))+" · "+t.label;
                        title=base;int suffix=2;while(!titles.add(ProfileList.groupKey(title)))title=base+" "+suffix++;
                        if(e.hasSource())cipher=SubscriptionVault.seal(id,SubscriptionVault.open(e.id,e.cipher));
                    }
                    next.add(new SubscriptionSources.Entry(id,cipher,title,seen.get(t),members.get(t),e.updatedAt,e.schedule,t));
                }
            }
            if(legacyAdded!=null){
                SubscriptionSources.Entry builtin=SubscriptionSources.find(next,SubscriptionSources.BUILTIN_ID);
                if(builtin==null)throw new IllegalStateException("Нет системной подписки");
                Set<String> seen=new LinkedHashSet<>(builtin.seen),members=new LinkedHashSet<>(builtin.members);
                seen.addAll(legacyAdded.seen);members.addAll(legacyAdded.members);seen.addAll(members);
                next.set(next.indexOf(builtin),new SubscriptionSources.Entry(builtin.id,builtin.cipher,SubscriptionSources.BUILTIN_TITLE,seen,members,Math.max(builtin.updatedAt,legacyAdded.updatedAt),builtin.schedule,NodeType.VPN));
            }
            if(changed||initProtected){
                ServerDatabase.Editor edit=prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(next,null,null));
                if(initProtected)edit.putStringSet(BUILTIN_PROTECTED_KEY,protectedIds);
                if(!edit.commit())throw new IllegalStateException();
            }
        }catch(Exception failure){error("Не удалось перенести старые подписки в новые категории");}
    }
    NodeType subscriptionType(String id){
        id=SubscriptionSources.canonicalSource(id);NodeType type=NodeType.view(id);if(type!=null)return type;
        SubscriptionSources.Entry e=SubscriptionSources.find(subscriptionSources(),id);
        return e==null||e.type==null?NodeType.VPN:NodeType.category(e.type);
    }
    Set<String> subscriptionMembers(String id){
        id=SubscriptionSources.canonicalSource(id);NodeType type=NodeType.view(id);
        List<SubscriptionSources.Entry> entries=subscriptionSources();
        if(type!=null)return NodeType.members(profiles,SubscriptionSources.currentMembers(entries),type);
        SubscriptionSources.Entry e=SubscriptionSources.find(entries,id);
        return e==null?Collections.emptySet():NodeType.members(profiles,e.members,subscriptionType(id));
    }
    List<Profile> subscriptionProfiles(String id){return SubscriptionSources.presentProfiles(profiles,subscriptionMembers(id));}
    // A manually created proxy or relay is added to its fixed local subscription
    // in the same DB transaction as the shared profile pool. Existing identities
    // and measurements are retained even if the same node is added twice.
    Profile addManualNode(Profile profile){
        checkSubscriptionEdit();
        if(GatewaySharingService.blocksVpn(this))throw new IllegalStateException("Завершите текущую операцию");
        NodeType type=NodeType.category(profile);
        String targetId=SubscriptionSources.addedId(type),identity=ProfileList.identity(profile);
        List<SubscriptionSources.Entry> entries=subscriptionSources();
        SubscriptionSources.Entry target=SubscriptionSources.find(entries,targetId);
        List<Profile> merged=ProfileList.append(profiles,Collections.singletonList(profile));
        Profile stored=profile;
        for(Profile candidate:merged)if(identity.equals(ProfileList.identity(candidate))){stored=candidate;break;}
        if(target.members.contains(identity)&&merged.size()==profiles.size())return stored;
        Set<String> members=new LinkedHashSet<>(target.members),seen=new LinkedHashSet<>(target.seen);
        members.add(identity);seen.add(identity);
        SubscriptionSources.Entry next=new SubscriptionSources.Entry(targetId,target.cipher,SubscriptionSources.ADDED_TITLE,seen,members,target.hasSource()?target.updatedAt:System.currentTimeMillis(),target.schedule,type);
        try{
            ServerDatabase.Editor edit=prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(entries,next,null));
            if(merged.size()!=profiles.size())edit.putProfiles("profiles",merged).putInt("index",selected);
            if(!edit.commit())throw new IllegalStateException();
        }catch(Exception failure){throw new IllegalStateException("Не удалось сохранить в подписку «Добавленные»");}
        if(merged.size()!=profiles.size()){profiles=merged;groupOrder();}
        refresh();return stored;
    }
    String createLocalSubscription(String rawTitle){return createLocalSubscription(rawTitle,NodeType.VPN);}
    String createLocalSubscription(String rawTitle,NodeType type){
        if(importing||checking||speedChecking||state!=State.IDLE)
            throw new IllegalStateException("Отключите VPN и завершите текущую операцию");
        String id=persistLocalSubscription(rawTitle,null,profiles,type);
        refresh();
        return id;
    }
    interface SaveSubscriptionListener {
        void onSaved(String id,String error);
    }
    void saveSubscriptionAs(String rawTitle,String sourceId,SaveSubscriptionListener listener){
        if(sourceId==null)throw new IllegalArgumentException("Не выбрана подписка");
        if(importing||checking||speedChecking||state!=State.IDLE||GatewaySharingService.blocksVpn(this))
            throw new IllegalStateException("Отключите VPN и завершите текущую операцию");
        final List<Profile> snapshot=profiles;
        importing=true;savingSubscription=true;
        update(State.IMPORTING,"Сохранение подписки…");
        imports.execute(()->{
            String id=null,message=null;
            try{id=persistLocalSubscription(rawTitle,sourceId,snapshot,subscriptionType(sourceId));}
            catch(IllegalArgumentException|IllegalStateException e){message=e.getMessage();}
            catch(RuntimeException e){message="Не удалось сохранить подписку";}
            final String result=id, failure=message==null&&id==null?"Не удалось сохранить подписку":message;
            main.post(()->{
                importing=false;savingSubscription=false;
                update(State.IDLE,result!=null?"Подписка сохранена":failure);
                listener.onSaved(result,failure);
            });
        });
    }
    private String persistLocalSubscription(String rawTitle,String copySourceId,List<Profile> snapshot,NodeType type){
        java.util.List<SubscriptionSources.Entry> entries=subscriptionSources();
        String title=checkedLocalTitle(rawTitle,entries,type);
        String id=SubscriptionMetadata.hash("local:"+java.util.UUID.randomUUID());
        java.util.Set<String> members=new java.util.LinkedHashSet<>();
        if(copySourceId!=null){
            SubscriptionSources.Entry source=NodeType.view(copySourceId)!=null?null:SubscriptionSources.find(entries,copySourceId);
            if(NodeType.view(copySourceId)==null&&source==null)throw new IllegalArgumentException("Исходная подписка не найдена");
            java.util.Set<String> allowed=source==null?SubscriptionSources.currentMembers(entries):source.members;
            for(Profile profile:SubscriptionSources.presentProfiles(snapshot,allowed))if(NodeType.category(profile)==type)members.add(ProfileList.identity(profile));
            if(members.isEmpty())throw new IllegalArgumentException("Нет серверов для сохранения");
            if(members.size()>SubscriptionSources.MAX_IDS)throw new IllegalArgumentException("Слишком много серверов для подписки");
        }
        // Keep existing profile identities and measurements in the shared pool.
        // The new subscription owns a separate membership set with no remote URL.
        SubscriptionSources.Entry entry=new SubscriptionSources.Entry(id,"",title,members,members,0,SubscriptionSchedule.defaults(),type);
        try{
            if(!prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(entries,entry,null)).commit())
                throw new IllegalStateException();
        }catch(Exception failure){throw new IllegalStateException("Не удалось сохранить подписку");}
        return id;
    }
    private String checkedLocalTitle(String rawTitle,List<SubscriptionSources.Entry> entries,NodeType type){
        String title=rawTitle.trim();
        String key=ProfileList.groupKey(title);
        if(key.isEmpty()||title.length()>100||NodeType.reserved(title))throw new IllegalArgumentException("Введите название до 100 символов");
        if(NodeType.reserved(title)||key.equals(ProfileList.groupKey("Все серверы"))||key.equals(ProfileList.groupKey("Все подписки"))||key.equals(ProfileList.groupKey("Общий пул")))
            throw new IllegalArgumentException("Это название зарезервировано");
        if(SubscriptionSources.findTitle(entries,title,type)!=null)
            throw new IllegalArgumentException("Подписка с таким названием уже существует");
        if(SubscriptionSources.ordinaryCount(entries)>=SubscriptionSources.MAX_SOURCES)
            throw new IllegalArgumentException("Достигнут лимит подписок: "+SubscriptionSources.MAX_SOURCES);
        return title;
    }
    // Membership-only edit: preserve the shared profile, its measurements and active VPN.
    boolean transferSubscriptionProfile(Profile profile,String fromId,String toId,boolean move){
        return transferSubscriptionProfiles(Collections.singletonList(profile),fromId,toId,move);
    }
    boolean transferSubscriptionProfiles(List<Profile> selected,String fromId,String toId,boolean move){
        if(importing||checking||speedChecking||GatewaySharingService.blocksVpn(this)||(state!=State.IDLE&&state!=State.ACTIVE))
            throw new IllegalStateException("Завершите текущую операцию");
        if(selected.isEmpty()||!new java.util.HashSet<>(profiles).containsAll(selected))
            throw new IllegalArgumentException("Выбранные серверы больше не доступны");
        if(move&&SubscriptionSources.isBuiltin(fromId)&&selected.stream().anyMatch(this::isBuiltinProfile))
            throw new IllegalArgumentException("Встроенные серверы нельзя перенести");
        if(toId==null||toId.isEmpty()||toId.equals(fromId))
            throw new IllegalArgumentException("Выберите другую подписку");
        List<SubscriptionSources.Entry> entries=subscriptionSources();
        SubscriptionSources.Entry from=fromId==null||NodeType.view(fromId)!=null?null:SubscriptionSources.find(entries,fromId);
        SubscriptionSources.Entry to=SubscriptionSources.find(entries,toId);
        java.util.Set<String> identities=new java.util.LinkedHashSet<>();
        for(Profile profile:selected)identities.add(ProfileList.identity(profile));
        if(to==null||selected.stream().anyMatch(p->NodeType.category(p)!=to.type)||(fromId!=null&&NodeType.view(fromId)==null&&(from==null||!from.members.containsAll(identities))))
            throw new IllegalArgumentException("Выбранные серверы должны принадлежать текущей подписке");
        if(move&&from==null)throw new IllegalArgumentException("Из общего пула можно только копировать");
        if(!move&&to.members.containsAll(identities))return false;
        java.util.Set<String> targetSeen=new java.util.LinkedHashSet<>(to.seen);
        java.util.Set<String> targetMembers=new java.util.LinkedHashSet<>(to.members);
        targetSeen.addAll(identities);targetMembers.addAll(identities);
        if(targetSeen.size()>SubscriptionSources.MAX_IDS||targetMembers.size()>SubscriptionSources.MAX_IDS)
            throw new IllegalArgumentException("Достигнут лимит серверов в подписке");
        SubscriptionSources.Entry target=new SubscriptionSources.Entry(to.id,to.cipher,to.title,targetSeen,targetMembers,to.updatedAt,to.schedule,to.type);
        List<SubscriptionSources.Entry> next=new java.util.ArrayList<>(entries.size());
        for(SubscriptionSources.Entry entry:entries){
            if(entry.id.equals(toId))next.add(target);
            else if(move&&entry.id.equals(fromId)){
                java.util.Set<String> remaining=new java.util.LinkedHashSet<>(entry.members);
                remaining.removeAll(identities);
                next.add(new SubscriptionSources.Entry(entry.id,entry.cipher,entry.title,entry.seen,remaining,entry.updatedAt,entry.schedule,entry.type));
            }else next.add(entry);
        }
        try{
            // Commit both membership changes together; never delete the underlying profile.
            if(!prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(next,null,null)).commit())
                throw new IllegalStateException();
        }catch(Exception failure){throw new IllegalStateException("Не удалось сохранить изменение подписок");}
        refresh();
        return true;
    }
    int subscriptionCount(SubscriptionSources.Entry entry){
        return subscriptionMembers(entry.id).size();
    }
    List<Profile> subscribedProfiles(){
        return subscriptionProfiles("");
    }
    private void checkSubscriptionEdit(){
        if(importing||savingSubscription||checking||speedChecking||(state!=State.IDLE&&state!=State.ACTIVE))
            throw new IllegalStateException("Завершите текущую операцию");
    }
    private void saveSubscriptionEntries(List<SubscriptionSources.Entry> entries){
        try{if(!prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(entries,null,null)).commit())throw new IllegalStateException();}
        catch(Exception failure){throw new IllegalStateException("Не удалось сохранить подписки");}
        refresh();
    }
    void renameSubscription(String id,String raw){
        checkSubscriptionEdit();
        if(SubscriptionSources.isSystem(id))throw new IllegalArgumentException("Системную подписку нельзя переименовать");
        List<SubscriptionSources.Entry> entries=subscriptionSources();
        SubscriptionSources.Entry old=SubscriptionSources.find(entries,id);
        if(old==null)throw new IllegalArgumentException("Подписка не найдена");
        String title=raw.trim(),key=ProfileList.groupKey(title);
        if(key.isEmpty()||title.length()>100||NodeType.reserved(title))throw new IllegalArgumentException("Введите название до 100 символов");
        for(String reserved:new String[]{"Все серверы","Все подписки","Общий пул"})if(key.equals(ProfileList.groupKey(reserved)))throw new IllegalArgumentException("Это название зарезервировано");
        for(SubscriptionSources.Entry e:entries)if(!e.id.equals(id)&&e.type==old.type&&key.equals(ProfileList.groupKey(e.title)))throw new IllegalArgumentException("Подписка с таким названием уже существует");
        entries.set(entries.indexOf(old),new SubscriptionSources.Entry(old.id,old.cipher,title,old.seen,old.members,old.updatedAt,old.schedule,old.type));
        saveSubscriptionEntries(entries);
    }
    void reorderSubscription(String from,String to){
        checkSubscriptionEdit();
        if(SubscriptionSources.isSystem(from)||SubscriptionSources.isSystem(to))return;
        List<SubscriptionSources.Entry> entries=subscriptionSources();
        SubscriptionSources.Entry a=SubscriptionSources.find(entries,from),b=SubscriptionSources.find(entries,to);
        if(a==null||b==null||a==b)return;
        int position=entries.indexOf(b);entries.remove(a);entries.add(position,a);saveSubscriptionEntries(entries);
    }
    void clearSubscription(String id){
        checkSubscriptionEdit();
        if(SubscriptionSources.isBuiltin(id))throw new IllegalArgumentException("Встроенную подписку нельзя очистить");
        List<SubscriptionSources.Entry> entries=subscriptionSources();
        SubscriptionSources.Entry old=SubscriptionSources.find(entries,id);
        if(old==null)throw new IllegalArgumentException("Сначала выберите подписку");
        entries.set(entries.indexOf(old),new SubscriptionSources.Entry(old.id,old.cipher,old.title,old.seen,Collections.emptySet(),old.updatedAt,old.schedule,old.type));
        saveSubscriptionEntries(entries);
    }
    void removeSubscriptionSource(String id){
        if(SubscriptionSources.isSystem(id)){error("Системную подписку нельзя удалить");refresh();return;}
        if(importing||checking||speedChecking||state!=State.IDLE)return;
        try{
            if(!prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(subscriptionSources(),null,id)).commit())
                throw new IllegalStateException();
            reconcileSubscriptionWork();report="Источник удалён; серверы сохранены";refresh();
        }catch(Exception e){error("Не удалось удалить источник");refresh();}
    }
    private SubscriptionSources.Entry registeredSource(String url)throws Exception{
        for(SubscriptionSources.Entry e:subscriptionSources()){
            if(e.hasSource()&&SubscriptionVault.open(e.id,e.cipher).equals(url))return e;
        }
        return null;
    }
    interface ImportResultListener {
        void onImported(String selectedId);
        void onExisting(SubscriptionSources.Entry entry);
        void onUnnamed(Subscription.Result result);
    }
    void importIntoSubscription(String input,String selectedId,ImportResultListener listener){
        runImport(input,null,false,null,false,selectedId,listener);
    }
    private void runImport(String input,String sourceId,boolean register,SubscriptionRefreshWorker.Ticket ticket,boolean clear) {
        runImport(input,sourceId,register,ticket,clear,"",null);
    }
    private void runImport(String input,String sourceId,boolean register,SubscriptionRefreshWorker.Ticket ticket,boolean clear,
                           String selectedId,ImportResultListener listener) {
        runImport(input,sourceId,register,ticket,clear,selectedId,listener,null,null);
    }
    void completeUnnamedImport(Subscription.Result prepared,String selectedId,String rawTitle,ImportResultListener listener){
        if(GatewaySharingService.blocksVpn(this)||importing||checking||speedChecking||(state!=State.IDLE&&state!=State.ACTIVE))
            throw new IllegalStateException("Завершите текущую операцию");
        if(rawTitle==null&&(selectedId==null||selectedId.isEmpty()))
            throw new IllegalArgumentException("Выберите пользовательскую подписку для импорта");
        String title=rawTitle==null?null:checkedLocalTitle(rawTitle,subscriptionSources(),NodeType.homogeneous(prepared.profiles));
        runImport("",null,false,null,false,selectedId,listener,prepared,title);
    }
    private void runImport(String input,String sourceId,boolean register,SubscriptionRefreshWorker.Ticket ticket,boolean clear,
                           String selectedId,ImportResultListener listener,Subscription.Result prepared,String localTitle) {
        final boolean interactive=listener!=null;
        if(GatewaySharingService.blocksVpn(this)||importing || (state!=State.IDLE && state!=State.ACTIVE) || speedChecking){finishAuto(ticket);return;}
        if(clear&&state!=State.IDLE){finishAuto(ticket);return;}
        if((register||sourceId!=null)&&(checking||(state!=State.IDLE&&
            !(state==State.ACTIVE&&new SubscriptionConnection(this).usesActiveVpn())))){finishAuto(ticket);return;}
        if(interactive&&checking)return;
        final String value=input.trim();
        if(value.isEmpty()&&sourceId==null&&prepared==null){finishAuto(ticket);return;}
        final SubscriptionSources.Entry previous;
        final android.net.Network autoNetwork;
        try{
            previous=sourceId!=null?SubscriptionSources.find(subscriptionSources(),sourceId):
                register?registeredSource(value):null;
            if(sourceId!=null&&(previous==null||!previous.hasSource()))throw new IllegalArgumentException();
            if(register)Subscription.validateUrl(value);
            autoNetwork=ticket==null?null:SubscriptionRefreshWorker.eligibleNetwork(this,previous.schedule);
            if(ticket!=null&&(ticket.cancellation.cancelled()||!previous.schedule.due(System.currentTimeMillis())||autoNetwork==null)){finishAuto(ticket);return;}
        }catch(Exception invalid){error("Некорректный или недоступный источник подписки");refresh();finishAuto(ticket);return;}
        cancelChecks();
        importing=true;
        if(state==State.IDLE) update(State.IMPORTING,ticket==null?"Импорт из буфера…":"Автообновление подписки…");
        else { report="Импорт из буфера…"; refresh(); }
        imports.execute(() -> {
            try {
                boolean savedSource=register||sourceId!=null;
                if(ticket!=null){
                    ticket.cancellation.check();
                    if(!autoNetwork.equals(SubscriptionRefreshWorker.eligibleNetwork(this,previous.schedule))){
                        ticket.cancellation.cancel();throw new java.io.IOException("Network changed");
                    }
                }
                String source=sourceId!=null?SubscriptionVault.open(previous.id,previous.cipher):value;
                boolean urlImport=ServerImportPolicy.isUrl(source);
                Subscription.Result imported=prepared!=null?prepared:(savedSource||(interactive?urlImport:(source.startsWith("https://")&&!source.contains("\n")))
                        ? fetchSubscription(source,autoNetwork,ticket==null?null:ticket.cancellation) : Subscription.decodeResult(source,Collections.emptyMap(),null));
                if(previous!=null&&previous.type!=null){
                    List<Profile> filtered=new ArrayList<>();
                    for(Profile p:imported.profiles)if(NodeType.category(p)==previous.type)filtered.add(p);
                    if(filtered.isEmpty())throw new IllegalArgumentException("В источнике нет элементов типа "+previous.type.label);
                    imported=imported.withProfiles(filtered);
                }
                final Subscription.Result typedImported=imported;
                final NodeType importedType=NodeType.homogeneous(imported.profiles);
                SubscriptionSources.Entry existing=previous;
                if(register&&existing==null){
                    Object title=imported.metadata.values.get("profile-title");
                    if(title instanceof String)existing=SubscriptionSources.findTitle(subscriptionSources(),(String)title,importedType);
                    if(existing!=null&&existing.type!=importedType)throw new IllegalArgumentException("Название уже используется подпиской другого типа");
                    if(existing!=null&&SubscriptionSources.isSystem(existing.id))throw new IllegalArgumentException("Системная подписка защищена");
                }
                final boolean replace=clear&&existing==null;
                final Subscription.Result identified;
                final SubscriptionSources.Plan plan;
                final String targetId;
                if(interactive){
                    List<SubscriptionSources.Entry> entries=subscriptionSources();
                    Object metadataTitle=imported.metadata.values.get("profile-title");
                    String title=metadataTitle instanceof String?((String)metadataTitle).trim():"";
                    if(prepared==null&&ProfileList.groupKey(title).isEmpty()){
                        main.post(()->{
                            importing=false;
                            String message="Выберите список для импорта";
                            if(state==State.IMPORTING)update(State.IDLE,message);else{report=message;refresh();}
                            listener.onUnnamed(typedImported);
                        });
                        return;
                    }
                    if(prepared!=null&&localTitle!=null){
                        String name=checkedLocalTitle(localTitle,entries,importedType);
                        String originalUrl=imported.sourceUrl;
                        targetId=originalUrl==null?SubscriptionMetadata.hash("local:"+java.util.UUID.randomUUID()):imported.sourceId;
                        if(SubscriptionSources.find(entries,targetId)!=null)throw new IllegalArgumentException("Источник уже сохранён");
                        identified=imported.withSourceId(targetId);
                        String encrypted=originalUrl==null?"":SubscriptionVault.seal(targetId,originalUrl);
                        SubscriptionSources.Entry empty=new SubscriptionSources.Entry(targetId,encrypted,name,Collections.emptySet(),Collections.emptySet(),0,SubscriptionSchedule.defaults(),importedType);
                        plan=SubscriptionSources.appendTo(empty,identified,System.currentTimeMillis());
                    }else if(prepared==null&&!ProfileList.groupKey(title).isEmpty()){
                        SubscriptionSources.Entry duplicate=SubscriptionSources.findTitle(entries,title,importedType);
                        if(duplicate==null&&urlImport)duplicate=registeredSource(source);
                        if(duplicate!=null){
                            if(duplicate.type!=importedType)throw new IllegalArgumentException("Название уже используется подпиской другого типа");
                            final SubscriptionSources.Entry found=duplicate;
                            main.post(()->{
                                importing=false;
                                if(state==State.IMPORTING)update(State.IDLE,"Подписка уже существует");else refresh();
                                listener.onExisting(found);
                            });
                            return;
                        }
                        targetId=urlImport?imported.sourceId:SubscriptionMetadata.hash("local:"+java.util.UUID.randomUUID());
                        identified=imported.withSourceId(targetId);
                        String cipher=urlImport?SubscriptionVault.seal(targetId,source):"";
                        plan=SubscriptionSources.plan(null,cipher,identified,System.currentTimeMillis(),true);
                    }else{
                        targetId=selectedId;
                        SubscriptionSources.Entry target=targetId.isEmpty()?null:SubscriptionSources.find(entries,targetId);
                        if(!targetId.isEmpty()&&target==null)throw new IllegalArgumentException("Подписка недоступна");
                        identified=target==null?imported:imported.withSourceId(targetId);
                        plan=target==null?null:SubscriptionSources.appendTo(target,identified,System.currentTimeMillis());
                    }
                }else{
                    String stableId=existing==null?imported.sourceId:existing.id;
                    targetId=stableId;
                    identified=stableId.equals(imported.sourceId)?imported:imported.withSourceId(stableId);
                    plan=savedSource?SubscriptionSources.plan(existing,!register&&existing!=null?existing.cipher:
                        SubscriptionVault.seal(stableId,source),identified,System.currentTimeMillis(),ticket==null):null;
                }
                List<Profile> result=imported.profiles;
                main.post(() -> {
                    if(ticket!=null&&ticket.cancellation.cancelled()){
                        importing=false;if(state==State.IMPORTING)update(State.IDLE,"Автообновление отменено");else refresh();
                        finishAuto(ticket);return;
                    }
                    List<Profile> base=replace?builtinProfiles():profiles;
                    List<Profile> merged=ProfileList.append(base,plan==null?result:plan.candidates);
                    int added=merged.size()-base.size();
                    int listAdded=added,listTotal=merged.size();
                    ServerDatabase.Editor edit=prefs.edit();
                    if(added>0||replace)edit.putProfiles("profiles",merged).putInt("index",replace?0:selected);
                    try {
                        if(interactive&&plan!=null){
                            SubscriptionSources.Entry before=SubscriptionSources.find(subscriptionSources(),targetId);
                            java.util.Set<String> known=new java.util.HashSet<>();
                            if(before!=null)for(Profile p:profiles){
                                String id=ProfileList.identity(p);if(before.members.contains(id))known.add(id);
                            }
                            listAdded=0;listTotal=0;
                            for(Profile p:merged){
                                String id=ProfileList.identity(p);
                                if(plan.entry.members.contains(id)){listTotal++;if(!known.contains(id))listAdded++;}
                            }
                        }
                        // Replace only after a successful non-empty import. Keep a
                        // recoverable copy and atomically reset the old scan.
                        if(replace){
                            if(merged.isEmpty())throw new IllegalStateException("Нет серверов для замены");
                            if(!profiles.isEmpty()){
                                List<Profile> backup=profiles;
                                if(checkpoint!=null&&checkpoint.deleteBad&&checkpoint.removed()>0){
                                    String raw=prefs.getString("scan_backup","");
                                    if(raw.isEmpty())throw new IllegalStateException("Нет резервной копии");
                                    backup=ProfileList.append(Subscription.decode(raw),profiles);
                                }
                                edit.putProfiles("scan_backup",backup);
                            }
                            edit.remove(ScanCheckpoint.KEY).remove("verified_ids");
                        }
                        edit.putString("subscription_receipts_v1",SubscriptionMetadata.store(
                            prefs.getString("subscription_receipts_v1","[]"),identified.metadata.receipt(identified,added,System.currentTimeMillis())));
                        if(plan!=null){
                            edit.putString("subscription_events_v1",subscriptionEvent(plan.entry.id,"Успешно",result.size(),interactive?listAdded:added));
                            edit.putString(SubscriptionSources.KEY,SubscriptionSources.write(subscriptionSources(),plan.entry,null));
                            if(SubscriptionSources.isBuiltin(plan.entry.id)&&savedSource){
                                Set<String> protectedIds=new LinkedHashSet<>(builtinMembers());
                                for(Profile p:result)protectedIds.add(ProfileList.identity(p));
                                edit.putStringSet(BUILTIN_PROTECTED_KEY,protectedIds);
                            }
                        }
                        if(!edit.commit())throw new IllegalStateException("Не удалось записать импорт");
                    } catch(Exception e){
                        importing=false;error("Не удалось сохранить импорт");
                        if(state==State.IMPORTING)update(State.IDLE,"Ошибка сохранения импорта");else{report="Ошибка сохранения импорта";refresh();}
                        finishAuto(ticket);return;
                    }
                    boolean presetFailed=false;
                    try{
                        // Resolve against stored membership after deduplication:
                        // include existing members and never assign removed rows.
                        List<Profile> members=plan==null?result:SubscriptionSources.presentProfiles(merged,plan.entry.members);
                        if(importedType==NodeType.VPN)new ProfileCatalog(this).importServerTransports(members,plan==null?"":plan.entry.title,identified.sourceId,identified.metadata);
                    }catch(RuntimeException invalid){presetFailed=true;error("Не удалось создать транспортные пресеты подписки");}
                    if(replace){
                        checkpoint=null;scanRemoved=0;profiles=merged;selected=0;resetGroupOrder();
                        latency.clear();scanResults.clear();connectedSpeeds.clear();verifiedIds.clear();
                    }else if(added>0){profiles=merged;groupOrder();}
                    if(!profiles.isEmpty()&&!NodeType.vpn(profiles.get(selected)))for(int k=0;k<profiles.size();k++)if(NodeType.vpn(profiles.get(k))){remember(k);break;}
                    importing=false;
                    String message=(replace?"Список заменён · ":plan==null?"":"Источник сохранён · ")+"Добавлено: "+added+(ticket==null?" · дубликатов: ":" · пропущено: ")+(result.size()-added)+" · всего: "+profiles.size();
                    if(interactive&&plan!=null)message="Добавлено в подписку: "+listAdded+" · всего в списке: "+listTotal;
                    if(presetFailed)message+=" · Не удалось сохранить транспортный пресет";
                    else if(identified.metadata.routingOffered&&identified.metadata.offer==null)message+=" · Маршрутизация подписки не распознана";
                    else if(identified.metadata.offer!=null&&!identified.metadata.offer.completeRouting)message+=" · Пресет маршрутизации сохранён неполным, не назначен автоматически";
                    else if(identified.metadata.offer!=null)message+=" · Настройки подписки импортированы";
                    if(state==State.IMPORTING) update(State.IDLE,message);
                    else { report=message; refresh(); }
                    if(plan!=null&&ticket==null)reconcileSubscriptionWork();
                    finishAuto(ticket);
                    try{ProviderGeoWorker.reconcile(this,true);}catch(Exception unavailable){error("Не удалось настроить геобазы подписки");}
                    if(interactive)listener.onImported(targetId);
                });
            } catch (Exception e) {
                main.post(() -> {
                    importing=false;
                    boolean cancelled=ticket!=null&&ticket.cancellation.cancelled();
                    if(ticket!=null&&!cancelled&&previous!=null){
                        try{
                            java.util.List<SubscriptionSources.Entry> entries=subscriptionSources();
                            SubscriptionSources.Entry current=SubscriptionSources.find(entries,previous.id);
                            if(current!=null&&current.schedule.enabled())
                                if(!prefs.edit().putString(SubscriptionSources.KEY,SubscriptionSources.write(entries,current.withSchedule(current.schedule.failed(System.currentTimeMillis())),null)).commit())
                                    error("Не удалось сохранить задержку повтора");
                        }catch(Exception unavailable){error("Не удалось сохранить задержку повтора");}
                    }
                    if(previous!=null&&!cancelled)try{prefs.edit().putString("subscription_events_v1",subscriptionEvent(previous.id,"Ошибка обновления",0,0)).apply();}catch(Exception ignored){}
                    String message=cancelled?"Автообновление отменено":"Ошибка импорта · "+diagnostic(e);
                    if(!cancelled)error(message);
                    if(state==State.IMPORTING) update(State.IDLE,message);
                    else { report=message; refresh(); }
                    finishAuto(ticket);
                });
            }
        });
    }

    private String subscriptionEvent(String id,String status,int profiles,int added)throws org.json.JSONException{
        org.json.JSONArray old=new org.json.JSONArray(prefs.getString("subscription_events_v1",prefs.getString("subscription_receipts_v1","[]")));
        org.json.JSONArray next=new org.json.JSONArray().put(new org.json.JSONObject().put("sourceId",id).put("time",System.currentTimeMillis()).put("status",status).put("profiles",profiles).put("added",added));
        for(int i=0;i<old.length()&&next.length()<100;i++){
            org.json.JSONObject event=old.optJSONObject(i);
            if(event!=null)next.put(new org.json.JSONObject().put("sourceId",event.optString("sourceId")).put("time",event.optLong("time")).put("status",event.optString("status","Успешно")).put("profiles",event.optInt("profiles")).put("added",event.optInt("added")));
        }
        return next.toString();
    }
    String subscriptionHistory(String id){
        try{
            org.json.JSONArray all=new org.json.JSONArray(prefs.getString("subscription_events_v1",prefs.getString("subscription_receipts_v1","[]")));
            StringBuilder out=new StringBuilder();
            for(int i=0;i<all.length();i++){
                org.json.JSONObject row=all.optJSONObject(i);
                if(row==null||!id.equals(row.optString("sourceId")))continue;
                if(out.length()>0)out.append("\n\n");
                out.append(new java.util.Date(row.optLong("time"))).append(" · ")
                    .append(row.optString("status","Успешно")).append(" · серверов: ").append(row.optInt("profiles"))
                    .append(" · добавлено: ").append(row.optInt("added"));
            }
            return out.length()==0?"История пока пуста":out.toString();
        }catch(Exception e){return "Не удалось прочитать историю";}
    }
    String subscriptionHistory(){return SubscriptionMetadata.display(prefs.getString("subscription_receipts_v1","[]"));}
    void clearSubscriptionHistory(){prefs.edit().remove("subscription_receipts_v1").apply();}
    java.util.List<RoutingOffer> routingOffers(){
        java.util.List<RoutingOffer> list=new java.util.ArrayList<>();
        try{
            org.json.JSONArray all=new org.json.JSONArray(prefs.getString("subscription_receipts_v1","[]"));
            for(int i=0;i<Math.min(all.length(),16);i++){
                org.json.JSONObject o=all.getJSONObject(i).optJSONObject("routingOffer");
                if(o!=null)try{list.add(RoutingOffer.deserialize(o));}catch(Exception invalid){}
            }
        }catch(Exception invalid){}
        return list;
    }
    /** Persist trust independently of the exported provider link and invalidate
     * only this profile's saved scan result in the same transaction. */
    boolean saveHy2Trust(Profile profile,Hy2TlsPolicy policy){
        if((state!=State.IDLE&&state!=State.ACTIVE)||importing||checking||speedChecking||!Hy2TlsPolicy.supportsTls(profile))return false;
        if(!Hy2TlsPolicy.DEFAULT.equals(policy.mode)&&Hy2TlsPolicy.sourceHasTrust(profile))return false;
        int index=profiles.indexOf(profile);if(index<0)return false;
        String id=ProfileList.identity(profile);
        java.util.Set<String> verifiedNext=new java.util.HashSet<>(verifiedIds);verifiedNext.remove(id);
        try{
            ServerDatabase.Editor edit=prefs.edit().putStringSet("verified_ids",verifiedNext);
            if(Hy2TlsPolicy.DEFAULT.equals(policy.mode))edit.remove(Hy2TlsPolicy.key(profile));
            else edit.putString(Hy2TlsPolicy.key(profile),policy.encode());
            ScanCheckpoint next=checkpoint;
            if(checkpoint!=null){
                next=ScanCheckpoint.parse(checkpoint.serialize());next.remove(id);
                edit.putString(ScanCheckpoint.KEY,next.serialize());
            }
            if(!edit.commit())return false;
            checkpoint=next;verifiedIds.clear();verifiedIds.addAll(verifiedNext);
            scanResults.remove(index);latency.remove(index);connectedSpeeds.remove(index);
            cancelChecks();refresh();return true;
        }catch(Exception failure){return false;}
    }

    boolean allowHy2Retry(java.util.List<Profile> selectedProfiles){
        if(state!=State.IDLE||importing||checking||speedChecking||selectedProfiles.isEmpty())return false;
        if(!hy2RetryAvailable())return false;
        java.util.Set<String> ids=new java.util.LinkedHashSet<>(),verifiedNext=new java.util.HashSet<>(verifiedIds);
        try{
            ScanCheckpoint next=ScanCheckpoint.parse(checkpoint.serialize());
            ServerDatabase.Editor edit=prefs.edit();
            for(Profile p:selectedProfiles){
                if(!hy2OfferEligible(p))return false;
                String id=ProfileList.identity(p);ids.add(id);verifiedNext.remove(id);next.remove(id);
                edit.putString(Hy2TlsPolicy.key(p),Hy2TlsPolicy.of(Hy2TlsPolicy.INSECURE,"").encode());
            }
            if(!edit.putString(ScanCheckpoint.KEY,next.serialize()).putStringSet("verified_ids",verifiedNext).commit())return false;
            checkpoint=next;verifiedIds.clear();verifiedIds.addAll(verifiedNext);
            for(Profile p:selectedProfiles){int index=profiles.indexOf(p);scanResults.remove(index);latency.remove(index);connectedSpeeds.remove(index);}
            hy2RetryTargets.clear();hy2RetryTargets.addAll(ids);cancelChecks();refresh();return true;
        }catch(Exception invalid){return false;}
    }

    /** Replace only this saved profile; never modify a running VPN or retain old measurements. */
    boolean replaceProfile(Profile before,Profile after) {
        if(state!=State.IDLE||importing||checking||speedChecking||isBuiltinProfile(before))return false;
        int index=profiles.indexOf(before);if(index<0)return false;
        String oldKey=ProfileList.identity(before),newKey=ProfileList.identity(after);
        if(oldKey.equals(newKey))return true;
        for(Profile other:profiles)if(other!=before&&ProfileList.identity(other).equals(newKey))return false;
        List<Profile> next=new java.util.ArrayList<>(profiles);next.set(index,after);
        java.util.Set<String> verifiedNext=new java.util.HashSet<>(verifiedIds);
        verifiedNext.remove(oldKey);verifiedNext.remove(newKey);
        try{
            List<Profile> backup=profiles;
            if(checkpoint!=null&&checkpoint.deleteBad&&checkpoint.removed()>0){
                String raw=prefs.getString("scan_backup","");
                if(raw.isEmpty())return false;
                backup=ProfileList.append(Subscription.decode(raw),profiles);
            }
            ServerDatabase.Editor edit=prefs.edit().putProfiles("profiles",next)
                .putInt("index",selected).putProfiles("scan_backup",backup)
                .putStringSet("verified_ids",verifiedNext);
            if(Hy2TlsPolicy.supportsTls(before))edit.remove(Hy2TlsPolicy.key(before));
            if(Hy2TlsPolicy.supportsTls(after))edit.remove(Hy2TlsPolicy.key(after));
            ScanCheckpoint nextCheckpoint=checkpoint;
            if(checkpoint!=null){
                nextCheckpoint=ScanCheckpoint.parse(checkpoint.serialize());
                nextCheckpoint.remove(oldKey);nextCheckpoint.remove(newKey);
                edit.putString(ScanCheckpoint.KEY,nextCheckpoint.serialize());
            }
            if(!edit.commit())return false;
            checkpoint=nextCheckpoint;
            profiles=next;groupOrder();verifiedIds.clear();verifiedIds.addAll(verifiedNext);
            scanResults.remove(index);latency.remove(index);connectedSpeeds.clear();
            cancelChecks();refresh();return true;
        }catch(Exception failure){return false;}
    }

    boolean queueListEdit(Profile target,boolean clear) {
        if(importing || (state!=State.IDLE && state!=State.ACTIVE)) return false;
        if(!clear && (!profiles.contains(target)||isBuiltinProfile(target))) return false;
        if(clear&&builtinProfiles().size()==profiles.size())return false;
        pendingDelete=clear?Collections.emptyList():Collections.singletonList(target);
        pendingClear=clear;
        if(state==State.IDLE) { applyListEdit(); refresh(); }
        return true;
    }

    boolean queueSelectedDelete(List<Profile> targets) {
        if(importing || (state!=State.IDLE && state!=State.ACTIVE) || targets.isEmpty()
                || !profiles.containsAll(targets)) return false;
        pendingDelete=new java.util.ArrayList<>(targets);pendingDelete.removeIf(this::isBuiltinProfile);pendingClear=false;
        if(pendingDelete.isEmpty()){pendingDelete=null;return false;}
        if(state==State.IDLE){applyListEdit();refresh();}
        return true;
    }

    void cancelListEdit() { pendingDelete=null; pendingClear=false; }

    private void applyListEdit() {
        if(!pendingClear && pendingDelete==null) return;
        boolean clear=pendingClear;
        List<Profile> targets=pendingDelete;
        cancelListEdit();
        if(!clear && (targets==null||!profiles.containsAll(targets))) return;
        List<Profile> previous=profiles;
        List<Profile> next=new java.util.ArrayList<>(previous);
        if(clear) next.removeIf(p->!isBuiltinProfile(p)); else next.removeIf(p->targets.contains(p)&&!isBuiltinProfile(p));
        if(next.size()==previous.size()) return;
        int chosen=remappedSelection(previous,next,selected);
        ServerDatabase.Editor edit=prefs.edit().putProfiles("profiles",next).putInt("index",chosen);
        java.util.Set<String> verifiedNext=new java.util.HashSet<>(verifiedIds);
        if(clear){
            verifiedNext.retainAll(builtinMembers());
            for(Profile target:previous)if(!isBuiltinProfile(target)&&Hy2TlsPolicy.supportsTls(target))edit.remove(Hy2TlsPolicy.key(target));
        }else for(Profile target:targets){
            verifiedNext.remove(ProfileList.identity(target));
            if(Hy2TlsPolicy.supportsTls(target))edit.remove(Hy2TlsPolicy.key(target));
        }
        ScanCheckpoint checkpointNext=checkpoint;
        try{
            List<Profile> backup=previous;
            if(checkpoint!=null&&checkpoint.deleteBad&&checkpoint.removed()>0){
                String raw=prefs.getString("scan_backup","");
                if(raw.isEmpty())throw new IllegalStateException("Нет резервной копии");
                backup=ProfileList.append(Subscription.decode(raw),previous);
            }
            edit.putProfiles("scan_backup",backup);
            if(checkpoint!=null){
                if(clear){checkpointNext=null;edit.remove(ScanCheckpoint.KEY);}
                else{
                    checkpointNext=ScanCheckpoint.parse(checkpoint.serialize());
                    for(Profile target:targets)checkpointNext.remove(ProfileList.identity(target));
                    edit.putString(ScanCheckpoint.KEY,checkpointNext.serialize());
                }
            }
            if(!edit.putStringSet("verified_ids",verifiedNext).commit())throw new IllegalStateException();
        }catch(Exception failed){error("Не удалось сохранить изменение списка");return;}
        checkpoint=checkpointNext;verifiedIds.clear();verifiedIds.addAll(verifiedNext);
        profiles=next;
        if(clear) resetGroupOrder(); else groupOrder();
        selected=chosen;
        connectedSpeeds.clear();
        remapMeasurements(previous,next,latency);
        remapMeasurements(previous,next,scanResults);
        cancelChecks();
        detail=clear?"Пользовательские серверы удалены · встроенные сохранены":"Удалено: "+(previous.size()-next.size())+" · осталось "+profiles.size();
    }

    private static int remappedSelection(List<Profile> previous,List<Profile> next,int selected){
        if(next.isEmpty())return 0;
        int found=selected>=0&&selected<previous.size()?next.indexOf(previous.get(selected)):-1;
        int candidate=found>=0?found:Math.min(Math.max(0,selected),next.size()-1);
        if(NodeType.vpn(next.get(candidate)))return candidate;
        for(int i=0;i<next.size();i++)if(NodeType.vpn(next.get(i)))return i;
        return candidate;
    }
    private static <T> void remapMeasurements(List<Profile> previous,List<Profile> next,Map<Integer,T> values){
        Map<Profile,Integer> positions=new java.util.IdentityHashMap<>();
        for(int i=0;i<next.size();i++)positions.put(next.get(i),i);
        Map<Integer,T> kept=new HashMap<>();
        for(Map.Entry<Integer,T> e:values.entrySet()){
            int old=e.getKey();if(old<0||old>=previous.size())continue;
            Integer index=positions.get(previous.get(old));if(index!=null)kept.put(index,e.getValue());
        }
        values.clear();values.putAll(kept);
    }
    boolean canReorder(){return state==State.IDLE&&!importing&&!checking&&!speedChecking;}
    boolean hasManualProfileOrder(){return prefs.getBoolean("manual_profile_order",false);}
    // Called once at the end of a live drag. All indices refer to the same,
    // unchanged list snapshot; preserve identity, selection and measurements.
    boolean saveServerOrder(List<Profile> snapshot,List<Integer> order){
        if(!canReorder()||snapshot!=profiles||order.size()!=snapshot.size())return false;
        boolean[] used=new boolean[snapshot.size()];
        List<Profile> next=new java.util.ArrayList<>(snapshot.size());
        for(Integer index:order){
            if(index==null||index<0||index>=used.length||used[index])return false;
            used[index]=true;next.add(snapshot.get(index));
        }
        int chosen=remappedSelection(snapshot,next,selected);
        List<String> groups=ProfileList.reconcileGroupOrder(Collections.emptyList(),ProfileList.names(next));
        if(!prefs.edit().putProfiles("profiles",next).putInt("index",chosen)
            .putBoolean("manual_profile_order",true).putString("group_order",new org.json.JSONArray(groups).toString()).commit())return false;
        profiles=next;selected=chosen;groupOrder=groups;groupOrderSource=next;
        remapMeasurements(snapshot,next,latency);remapMeasurements(snapshot,next,scanResults);
        remapMeasurements(snapshot,next,connectedSpeeds);refresh();return true;
    }
    boolean moveServer(Profile from,Profile to){
        if(!canReorder()||from==to||!profiles.contains(from)||!profiles.contains(to))return false;
        String a=ProfileList.groupKey(ProfileList.displayName(from)),b=ProfileList.groupKey(ProfileList.displayName(to));
        if(!a.equals(b)){
            if(groupOrder().size()!=profiles.size())return false;
            return moveGroup(a,b);
        }
        List<Profile> old=profiles,next=new java.util.ArrayList<>(old);
        int target=next.indexOf(to);next.remove(from);next.add(target,from);
        int chosen=remappedSelection(old,next,selected);
        if(!prefs.edit().putProfiles("profiles",next).putInt("index",chosen).commit())return false;
        profiles=next;selected=chosen;
        remapMeasurements(old,next,latency);remapMeasurements(old,next,scanResults);
        remapMeasurements(old,next,connectedSpeeds);refresh();return true;
    }
    boolean moveGroup(String from,String to){
        if(!canReorder()||from.equals(to))return false;
        if(hasManualProfileOrder()){
            List<String> names=ProfileList.names(profiles);
            List<Integer> moved=new java.util.ArrayList<>(),remaining=new java.util.ArrayList<>();
            int fromFirst=-1,toFirst=-1;
            for(int i=0;i<profiles.size();i++){
                String key=ProfileList.groupKey(names.get(i));
                if(key.equals(from)){if(fromFirst<0)fromFirst=i;moved.add(i);}
                else{if(key.equals(to)&&toFirst<0)toFirst=i;remaining.add(i);}
            }
            if(fromFirst<0||toFirst<0)return false;
            int insert=-1;
            boolean after=fromFirst<toFirst;
            for(int i=0;i<remaining.size();i++)if(ProfileList.groupKey(names.get(remaining.get(i))).equals(to)){
                insert=after?i+1:i;if(!after)break;
            }
            if(insert<0)return false;
            remaining.addAll(insert,moved);
            return saveServerOrder(profiles,remaining);
        }
        List<String> order=new java.util.ArrayList<>(groupOrder());
        int index=order.indexOf(to);if(index<0||!order.remove(from))return false;
        order.add(index,from);
        if(!prefs.edit().putString("group_order",new org.json.JSONArray(order).toString()).commit())return false;
        groupOrder=order;groupOrderSource=null;
        // New list reference forces both visible list and category ordering to refresh.
        profiles=new java.util.ArrayList<>(profiles);refresh();return true;
    }

    void update(State next, String text) {
        if(next==State.PERMISSION||next==State.STARTING||next==State.SWITCHING||next==State.ACTIVE)connectionFailed=false;
        if(next==State.PERMISSION||next==State.STARTING||next==State.SWITCHING||next==State.IMPORTING){
            hy2ConnectOffer=null;hy2ScanOfferReady=false;
        }
        if(next==State.SCANNING&&state!=State.SCANNING){scanProfileId=null;scanProgressTotal=profiles.size();scanProgressDone=0;}
        if (next == State.STOPPING || next == State.IDLE) {
            liveDnsSnapshot=null;
            cancelChecks();
            if (next == State.IDLE) { scanSourceId=null;scanProfileId=null; modeRestartPending=false; pendingHandoffTarget=null; active = -1; activeEngine = ""; activeHostTun = false; awgMode=false; byeDpiMode=false; actualConnectionMode=""; byeDpiUdpNoticePending=false; pendingAwg=null; pendingByeDpi=null; pendingByeDpiComparison=null; pendingUdpRouteCheck=null; awgLatency=-1; }
        }
        state = next;
        detail = text;
        if(next==State.IDLE) applyListEdit();
        if (listener != null) listener.run();
    }

    void error(String safeText) {
        if (errors.size() == 50) errors.removeLast();
        errors.addFirst(DateFormat.getTimeInstance().format(new Date()) + "  " + safeText);
    }

    void fail(String safeText) {
        connectionFailed=state==State.PERMISSION||state==State.STARTING||state==State.SWITCHING||state==State.STOPPING;
        hy2RetryTargets.clear();
        error(safeText);
        update(State.IDLE, safeText);
    }

    String journal() { return errors.isEmpty() ? "Ошибок нет" : String.join("\n\n", errors); }
    void clearJournal() { errors.clear(); }

    static String diagnostic(Exception e) {
        if (e instanceof UnknownHostException) return "Ошибка DNS";
        if (e instanceof SSLException) return "Ошибка TLS";
        if (e instanceof SocketTimeoutException) return "Время ожидания истекло";
        if (e instanceof ConnectException) return "Сервер недоступен";
        String m = e.getMessage();
        if(e instanceof IllegalArgumentException && m!=null && (m.startsWith("AmneziaWG: проверьте ")||m.equals("AmneziaWG: неверный формат профиля")))return m;
        if(m!=null&&(m.equals("Relay: параметры не заданы")||m.equals("Relay: домен подписки не совпадает")||
            m.equals("Relay: нет DNS обычной сети")||m.equals("Relay: соединение не установлено")||
            m.equals("Не удалось прочитать параметры relay")))return m;
        if (m != null && (m.matches("HTTP [0-9]{3}") || Arrays.asList(
                "Server returned HTML, not a subscription", "Invalid JSON subscription", "No supported JSON profiles",
                "Unsupported subscription format", "No supported profiles", "Too many redirects",
                "Активный VPN недоступен", "Отключите VPN для выбранного типа загрузки", "Активный VPN: требуется доступный прокси и HTTPS в пресете", "Резервный VPN: требуется HTTPS в пресете", "Нет подходящих резервных серверов", "Обычная сеть недоступна",
                "Insecure redirect rejected", "Redirect without Location", "Subscription too large",
                "HTTPS required", "Unsafe subscription URL", "Unsafe subscription address", "Cross-origin redirect rejected", "Too many profiles",
                "ByeDPI подписок: библиотека отсутствует", "ByeDPI подписок: выберите пресет или проверьте домен", "Отключите VPN; требуется обычная сеть",
                "Domain Fronting: домен подписки не совпадает с Host", "Domain Fronting: параметры не заданы", "Domain Fronting: требуется обновление нативного AAR",
                "Domain Fronting: защищённое соединение не установлено", "Domain Fronting: не удалось загрузить подписку",
                "Domain Fronting: ошибка нативного загрузчика", "Domain Fronting: ответ не подтверждён", "HTTP/3: требуется обновление нативного AAR", "HTTP/3: не удалось загрузить подписку", "HTTP/3 не подтверждён", "HTTP/3: ошибка нативного загрузчика").contains(m))) return m;
        return e.getClass().getSimpleName();
    }
    private List<Profile> subscriptionFallbackProfiles(SubscriptionConnection options){
        List<Profile> candidates=new ArrayList<>();
        if(options.source()==SubscriptionConnection.Source.BUILTIN)candidates.addAll(builtinProfiles());
        else{
            Set<String> members=new HashSet<>(),selected=options.selected();
            for(SubscriptionSources.Entry entry:subscriptionSources())
                if(options.source()==SubscriptionConnection.Source.ALL||selected.contains(entry.id))members.addAll(entry.members);
            for(Profile profile:profiles)if(members.contains(ProfileList.identity(profile)))candidates.add(profile);
        }
        candidates.removeIf(p->!NodeType.vpn(p)||p.isAwg()||(options.verifiedOnly()&&!isVerified(p)));
        return candidates;
    }
    private static boolean terminalSubscriptionFailure(java.io.IOException failure){
        String message=failure.getMessage();
        return message!=null&&(message.startsWith("HTTP ")||message.startsWith("Unsafe ")||
            message.toLowerCase(java.util.Locale.ROOT).contains("redirect")||message.equals("Subscription too large")||message.equals("Cancelled"));
    }
    private Subscription.Result fetchSubscription(String address,android.net.Network network,Subscription.Cancellation cancellation)throws java.io.IOException{
        Subscription.validateUrl(address);
        SubscriptionConnection options=new SubscriptionConnection(this);
        SettingsRepository repo=new SettingsRepository(this);
        SubscriptionConnection.Mode mode=options.mode();
        if(cancellation!=null)cancellation.check();
        if(state==State.ACTIVE){
            if(!options.usesActiveVpn())throw new java.io.IOException("Отключите VPN для выбранного типа загрузки");
            ActiveSubscriptionProxy active=subscriptionUpstream;
            if(active==null||!options.httpsCompatible(repo))throw new java.io.IOException("Активный VPN: требуется доступный прокси и HTTPS в пресете");
            return active.fetch(this,address,repo,cancellation);
        }
        if(mode==SubscriptionConnection.Mode.ACTIVE)throw new java.io.IOException("Активный VPN недоступен");
        if(state!=State.IMPORTING||systemLockdown)throw new java.io.IOException("Обычная сеть недоступна");
        android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
        if(cm==null)throw new java.io.IOException("Network changed");
        android.net.Network ordinary=network==null?cm.getActiveNetwork():network;
        android.net.NetworkCapabilities caps=ordinary==null?null:cm.getNetworkCapabilities(ordinary);
        if(caps==null||!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||!ordinary.equals(cm.getActiveNetwork()))
            throw new java.io.IOException("Network changed");
        for(android.net.Network n:cm.getAllNetworks()){
            android.net.NetworkCapabilities c=cm.getNetworkCapabilities(n);
            if(c!=null&&c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN))throw new java.io.IOException("VPN present");
        }
        java.io.IOException failure=null;
        if(mode!=SubscriptionConnection.Mode.BACKUP){
            try{return fetchSubscriptionPrimary(address,ordinary,cancellation);}
            catch(java.io.IOException unavailable){
                if(cancellation!=null)cancellation.check();
                if(mode==SubscriptionConnection.Mode.DIRECT||terminalSubscriptionFailure(unavailable))throw unavailable;
                failure=unavailable;
            }
        }
        if(!options.httpsCompatible(repo)){
            if(failure!=null)throw failure;
            throw new java.io.IOException("Резервный VPN: требуется HTTPS в пресете");
        }
        List<Profile> fallback=subscriptionFallbackProfiles(options);
        if(fallback.isEmpty()){
            if(failure!=null)throw failure;
            throw new java.io.IOException("Нет подходящих резервных серверов");
        }
        try{return TunnelService.fetchBuiltinSubscription(this,fallback,address,ordinary,cancellation);}
        catch(java.io.IOException unavailable){
            if(failure==null)throw unavailable;
            failure.addSuppressed(unavailable);throw failure;
        }
    }
    private Subscription.Result fetchSubscriptionPrimary(String address,android.net.Network network,Subscription.Cancellation cancellation)throws java.io.IOException{
        SettingsRepository repo=new SettingsRepository(this);
        String method=repo.subscriptionMode();
        if(!"auto_transport".equals(method))return fetchSubscriptionUsing(address,network,cancellation,repo,method);
        java.io.IOException failure=new java.io.IOException("Авто: выбранные транспорты недоступны");
        List<String> choices=repo.subscriptionAutoModes();
        if(choices.isEmpty())throw failure;
        for(String candidate:choices){
            if(cancellation!=null)cancellation.check();
            if(candidate.contains("byedpi")&&!ByeDpiScanner.available(this))continue;
            try{
                Subscription.Result result=fetchSubscriptionUsing(address,network,cancellation,repo,candidate);
                if(cancellation!=null)cancellation.check();
                android.util.Log.i("IglaSubscription","AUTO_SELECTED "+candidate);
                return result;
            }catch(java.io.IOException unavailable){
                if(cancellation!=null)cancellation.check();
                if(terminalSubscriptionFailure(unavailable))throw unavailable;
                failure.addSuppressed(unavailable);
                android.util.Log.i("IglaSubscription","AUTO_FAILED "+candidate);
            }
        }
        throw failure;
    }
    private Subscription.Result fetchSubscriptionUsing(String address,android.net.Network network,Subscription.Cancellation cancellation,SettingsRepository repo,String method)throws java.io.IOException{
        if("byedpi".equals(method))return SubscriptionByeDpi.fetch(this,address,network,cancellation);
        if(RelaySettings.DNSTT.equals(method)||RelaySettings.DNS.equals(method)||RelaySettings.API.equals(method)||RelaySettings.ICMP.equals(method)||RelaySettings.MASQUE.equals(method)||RelaySettings.TURN.equals(method)||RelaySettings.WEBRTC.equals(method)||CloudRelay.mode(method))
            return SubscriptionRelay.fetch(this,address,RelaySettings.read(this,method),network,cancellation);
        if("ech_fragment".equals(method))return SubscriptionEch.fetchEchFragmented(address,repo.subscriptionEchDoh(),network,cancellation);
        if("auto_ech".equals(method)){
            String doh=repo.subscriptionEchDoh();
            try{return SubscriptionEch.fetch(address,doh,network,cancellation);}
            catch(java.io.IOException direct){
                if(cancellation!=null)cancellation.check();
                if(!ByeDpiScanner.available(this))throw direct;
                try{return SubscriptionByeDpi.fetchNative(this,address,doh,null,network,cancellation);}
                catch(java.io.IOException combined){
                    if(cancellation!=null)cancellation.check();
                    combined.addSuppressed(direct);throw combined;
                }
            }
        }
        if("http3_ech".equals(method))return SubscriptionEch.fetchHttp3Ech(address,repo.subscriptionEchDoh(),network,cancellation);
        if("http3".equals(method))return SubscriptionEch.fetchHttp3(address,repo.subscriptionEchDoh(),network,cancellation);
        if("ech_byedpi".equals(method))return SubscriptionByeDpi.fetchNative(this,address,repo.subscriptionEchDoh(),null,network,cancellation);
        if("fronting".equals(method)||"fronting_byedpi".equals(method)){
            SubscriptionFronting front=repo.subscriptionFronting();
            if(front==null)throw new java.io.IOException("Domain Fronting: параметры не заданы");
            if("fronting_byedpi".equals(method))return SubscriptionByeDpi.fetchNative(this,address,repo.subscriptionEchDoh(),front,network,cancellation);
            return SubscriptionEch.fetchFronted(address,repo.subscriptionEchDoh(),front,network,cancellation);
        }
        if("ech".equals(method))return SubscriptionEch.fetch(address,repo.subscriptionEchDoh(),network,cancellation);
        if("https".equals(method))return Subscription.fetchResult(address,network,cancellation,repo.subscriptionDns());
        throw new java.io.IOException("Неизвестный транспорт подписки");
    }
}


