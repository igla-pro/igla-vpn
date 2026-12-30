package pro.igla.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;

import java.io.IOException;
import java.util.List;
import java.util.ArrayList;
import java.util.Set;
import java.util.HashSet;
import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;



import static pro.igla.vpn.IglaApp.State;

public final class TunnelService extends VpnService {
    static final String BYEDPI_CONNECT = "pro.igla.vpn.BYEDPI_CONNECT";
    static final String BYEDPI_COMPARE = "pro.igla.vpn.BYEDPI_COMPARE";
    static final String UDP_ROUTE_CHECK = "pro.igla.vpn.UDP_ROUTE_CHECK";
    private UdpRouteEvidence.Request udpRouteCheck;
    static final String AWG_CONNECT = "pro.igla.vpn.AWG_CONNECT";
    static final String SCAN = "pro.igla.vpn.SCAN";
    static final String RECONNECT_MODE="pro.igla.vpn.RECONNECT_MODE";
    private boolean restartMode;
    private static final String MANUAL_HANDOFF="manual_handoff";
    static final String REPLACE_PENDING="pro.igla.vpn.REPLACE_PENDING";
    static final String SHARE_START="pro.igla.vpn.SHARE_START", SHARE_STOP="pro.igla.vpn.SHARE_STOP", SHARE_REVOKE="pro.igla.vpn.SHARE_REVOKE";
    static final String REFRESH_GATEWAY="pro.igla.vpn.REFRESH_GATEWAY";
    private volatile Profile gatewayVerifiedProfile;
    private volatile String gatewayVerifiedEngine;
    static final String LATENCY_DIAGNOSTIC = "pro.igla.vpn.LATENCY_DIAGNOSTIC";
    static final String SPEED = "pro.igla.vpn.SPEED";
    static final String CANCEL_SPEED = "pro.igla.vpn.CANCEL_SPEED";
    static final String CHECK = "pro.igla.vpn.CHECK";
    static final String SWITCH = "pro.igla.vpn.SWITCH";
    static final String EXTRA_ENGINE_MODE = "engine_mode";
    static final String CONNECT = "pro.igla.vpn.CONNECT";
    static final String AUTO_CONNECT = "pro.igla.vpn.AUTO_CONNECT";
    static final String DISCONNECT = "pro.igla.vpn.DISCONNECT";
    private static final String CHANNEL = "vpn";
    private static final int NOTIFICATION = 5;

    // Serialize start/stop across service recreation, including revocation during startLoop.
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();
    // The bootstrap proxy shares the same native-core ownership lane as VPN and scans.
    static Subscription.Result fetchBuiltinSubscription(IglaApp app,List<Profile> profiles,String address,
            android.net.Network network,Subscription.Cancellation cancellation)throws IOException{
        java.util.concurrent.Future<Subscription.Result> task=worker.submit(()->BuiltinSubscriptionProxy.fetch(app,profiles,address,network,cancellation));
        try{return task.get();}
        catch(InterruptedException interrupted){if(cancellation!=null)cancellation.cancel();Thread.currentThread().interrupt();throw new IOException("Cancelled");}
        catch(java.util.concurrent.ExecutionException failed){
            Throwable cause=failed.getCause();
            if(cause instanceof IOException)throw (IOException)cause;
            throw new IOException("Встроенные серверы: автономное ядро недоступно");
        }
    }
    private IglaApp app;
    private volatile boolean stopping;
    private boolean started;
    private boolean measuringSpeed;
    private volatile long speedGeneration;
    private volatile XrayScanProxy activeSpeedProxy;
    private volatile XrayScanProxy activeScanProxy;
    private volatile java.util.concurrent.FutureTask<?> activeRoutedRequest;
    private java.util.concurrent.Future<?> speedTask;
    private static final long SCAN_PING_BUDGET_MS=18000;
    private static long scanTunSpeedBudget(ScanTimeouts limits){
        // Allow VPN readiness (up to 3.5 s) and cleanup overhead, not a shorter request limit.
        return pro.igla.tunspeed.SpeedProbePolicy.batchBudget(limits.speedAttemptMs())+4500;
    }
    private final ExecutorService speedWorker=Executors.newSingleThreadExecutor();
    private boolean scanning;
    private boolean scanByeDpi;
    private boolean scanUseVpnDns,scanUseVpnTransport;
    private boolean searchSession;
    private String searchTransportId="",searchByeDpiPreset="";
    private String scanRelayMode="off";
    private boolean offerHy2Scan,hy2RetryScan,scanCaptureHy2,scanCertRejected,connectCertRejected;
    private boolean eligibleHy2(Profile p){
        return Hy2TlsPolicy.permitsTrustOffer(p)&&app.engines.available(EngineManager.SING)
            &&Hy2TlsPolicy.DEFAULT.equals(app.engines.hy2Trust(p).mode);
    }
    private RoutingSettings routing=RoutingSettings.defaults();
    private RoutingSettings requestedRouting=RoutingSettings.defaults();
    private android.net.Network countryNetwork;
    private String countryCode="";
    private long countryCheckedAt;
    private String countryNotice="";
    private DnsSettings dns=DnsSettings.defaults();
    private ConnectionSettings connection=ConnectionSettings.defaults();
    private String liveTransportId;
    private TransportFields liveTransportFields=new TransportFields(),scanTransportFields=new TransportFields();
    private void loadServerTransport(Profile profile){
        SettingsRepository repo=SettingsRepository.forServer(this,profile);
        liveTransportId=repo.transportId();
        liveTransportFields=new ProfileCatalog(this).transportFields(liveTransportId);
        requestedRouting=repo.effectiveRouting();routing=requestedRouting;
        connection=liveTransportFields.connectionFor(profile,repo.connection());dns=repo.dns().livePolicy();chain=repo.chain();chainEntries=chain.entries(app.profiles);
        dns.validate(routing);connection.validateDns(dns);
        if(chain.enabled&&chainEntries.isEmpty())throw new IllegalArgumentException("Сервер цепочки отсутствует");
    }
    private String effectiveTransportSummary="";
    private String effectiveTransportNotice="";
    private RecoverySettings recovery=RecoverySettings.defaults();
    private ChainSettings chain=ChainSettings.defaults();
    private List<Profile> chainEntries=java.util.Collections.emptyList();
    // Main-thread-only timer state; all probes and native transitions use worker.
    private int healthFailures;
    private volatile long healthEpoch;
    private android.net.ConnectivityManager.NetworkCallback recoveryNetworkCallback;
    private boolean recovering;
    private final Runnable healthTimer=this::checkHealth;
    private String scanProgress="";
    private volatile boolean restarting;
    private EngineManager.Candidate current;
    private VpnEngine activeAdapter;
    private volatile long sessionGeneration;
    private boolean tunHost;
    private boolean cleanupFailed;
    private VpnEngine.Session core;
    private AwgSession awgSession;
    private android.net.ConnectivityManager.NetworkCallback awgNetworkCallback;
    private volatile TunLease tun;
    private volatile android.net.Network ordinaryNetwork;
    private volatile ShareUpstream shareUpstream;
    private volatile ShareGateway sharing;
    private volatile String scanNetwork="";
    private ScanCheckpoint scanOwner;

    @Override public void onCreate() {
        super.onCreate();
        app = (IglaApp) getApplication();
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW));
    }

    // API 35 can remove the final VPN binding before AMS handles process death.
    // Keep a same-process client of the identical system binding while verified.
    // No AUTO_CREATE: this binding cannot launch a stopped VPN or override policy.
    private boolean api35GuardBound;
    private final android.content.ServiceConnection api35UnbindGuard=new android.content.ServiceConnection(){
        @Override public void onServiceConnected(android.content.ComponentName name,android.os.IBinder binder){
            android.util.Log.i("IglaConnect","ALWAYS_ON_API35_GUARD_CONNECTED");
        }
        @Override public void onServiceDisconnected(android.content.ComponentName name){}
    };
    private void updateApi35UnbindGuard(){
        boolean needed=AlwaysOnPolicy.needsApi35UnbindGuard(android.os.Build.VERSION.SDK_INT,BuildConfig.SINGLE_APK_TUN,app.systemAlwaysOn);
        if(!needed){releaseApi35UnbindGuard();return;}
        if(api35GuardBound||stopping)return;
        try{
            Intent binding=new Intent(SERVICE_INTERFACE).setClass(this,TunnelService.class);
            api35GuardBound=bindService(binding,api35UnbindGuard,0);
            android.util.Log.i("IglaConnect","ALWAYS_ON_API35_GUARD bound="+api35GuardBound);
            if(!api35GuardBound)try{unbindService(api35UnbindGuard);}catch(IllegalArgumentException ignored){}
        }catch(RuntimeException failure){
            android.util.Log.w("IglaConnect","ALWAYS_ON_API35_GUARD_FAILED",failure);
        }
    }
    private void releaseApi35UnbindGuard(){
        if(!api35GuardBound)return;
        api35GuardBound=false;
        try{unbindService(api35UnbindGuard);}catch(IllegalArgumentException ignored){}
    }
    // A null Intent can only be delivered by Android when restarting a started service.
    // Persist a marker only for a verified system-owned VPN; clear it on orderly stop.
    private boolean stickySystemSession(){return getSharedPreferences("vpn_service_lifecycle",MODE_PRIVATE).getBoolean("system_session",false);}
    private void setStickySystemSession(boolean enabled){
        if(!getSharedPreferences("vpn_service_lifecycle",MODE_PRIVATE).edit().putBoolean("system_session",enabled).commit())
            android.util.Log.w("IglaConnect","ALWAYS_ON_SESSION_PERSIST_FAILED");
    }
    // Only set by an authorized system start or Android sticky restoration.
    private volatile boolean systemBootstrap;
    private int bootstrapFailures; // accessed on main thread only
    private boolean systemAlwaysOn(){
        return BuildConfig.SINGLE_APK_TUN&&android.os.Build.VERSION.SDK_INT>=29&&isAlwaysOn();
    }
    boolean systemLockdown(){
        return BuildConfig.SINGLE_APK_TUN&&android.os.Build.VERSION.SDK_INT>=29&&isLockdownEnabled();
    }
    private void updateSystemPolicy(){
        app.systemAlwaysOn=systemAlwaysOn();
        app.systemLockdown=systemLockdown();
        if(!app.systemAlwaysOn)releaseApi35UnbindGuard();
    }
    @Override public int onStartCommand(Intent intent, int flags, int id) {
        updateSystemPolicy();
        String action=intent==null?null:intent.getAction();
        if(DISCONNECT.equals(action)){restartMode=false;app.modeRestartPending=false;app.connectionFailed=false;}
        if(LATENCY_DIAGNOSTIC.equals(action)){
            if(started&&!stopping&&app.state==State.ACTIVE&&current!=null)
                scheduleConnectionLatency(sessionGeneration,current,connectionByeDpi,15);
            else if(!started)stopSelf();
            return START_NOT_STICKY;
        }
        if(RECONNECT_MODE.equals(action)){
            if(started&&!stopping&&(app.state==State.ACTIVE||app.state==State.STARTING||app.state==State.SWITCHING)&&!scanning&&!systemAlwaysOn()&&!systemLockdown()
                    &&!GatewaySharingService.blocksVpn(this)){
                restartMode=true;app.modeRestartPending=true;stopTunnel(null);
            }else if(!stopping){app.modeRestartPending=false;app.refresh();}
            return START_NOT_STICKY;
        }
        if(UDP_ROUTE_CHECK.equals(action)){
            UdpRouteEvidence.Request request=app.pendingUdpRouteCheck;app.pendingUdpRouteCheck=null;
            if(started||stopping){if(request!=null)request.finish(false);return START_NOT_STICKY;}
            udpRouteCheck=request;started=true;
            startForeground(NOTIFICATION,notification("Проверка UDP через VPN"));
            if(request==null||request.cancelled||app.state!=State.STARTING||!app.profiles.contains(request.profile)||
                    request.profile.isAwg()||prepare(this)!=null||systemAlwaysOn()||systemLockdown()||
                    GatewaySharingService.blocksVpn(this)||!BuildConfig.SINGLE_APK_TUN||BuildConfig.QA_PROXY_FIXTURE){
                stopTunnel(null,"UDP/TUN: проверка недоступна");return START_NOT_STICKY;
            }
            worker.execute(()->checkUdpRoutes(request));
            return START_NOT_STICKY;
        }
        if(BYEDPI_COMPARE.equals(action)){
            if(started||stopping)return START_NOT_STICKY;
            ByeDpiComparison.Request request=app.pendingByeDpiComparison;app.pendingByeDpiComparison=null;
            started=true;
            startForeground(NOTIFICATION,notification("Сравнение стратегий ByeDPI"));
            if(request==null||app.state!=State.STARTING||!app.profiles.contains(request.profile)||
                    request.profile.isAwg()||prepare(this)!=null||systemAlwaysOn()||systemLockdown()||
                    GatewaySharingService.blocksVpn(this)||!BuildConfig.SINGLE_APK_TUN||!ByeDpiScanner.available(this)){
                stopTunnel("Сравнение ByeDPI: VPN / профиль / ядро недоступны");return START_NOT_STICKY;
            }
            worker.execute(()->compareByeDpi(request));
            return START_NOT_STICKY;
        }
        if(BYEDPI_CONNECT.equals(action)){
            if(started||stopping)return START_NOT_STICKY;
            ByeDpiStandalone.Request request=app.pendingByeDpi;app.pendingByeDpi=null;
            started=true;
            startForeground(NOTIFICATION,notification(request==null?"Локальная маршрутизация":request.mode.label+" · подключение"));
            if(request==null||!app.byeDpiMode||prepare(this)!=null||systemAlwaysOn()||systemLockdown()
                    ||!BuildConfig.SINGLE_APK_TUN||(request.mode!=ConnectionMode.DIRECT&&!ByeDpiScanner.available(this))){
                stopTunnel("Локальная маршрутизация: нет разрешения или доступного ядра");return START_NOT_STICKY;
            }
            worker.execute(()->startStandaloneByeDpi(request));
            return START_NOT_STICKY;
        }
        if(AWG_CONNECT.equals(action)){
            if(started||stopping)return START_NOT_STICKY;
            AwgProfile profile=app.pendingAwg;app.pendingAwg=null;
            started=true;
            startForeground(NOTIFICATION,notification("AmneziaWG · подключение"));
            if(profile==null||!app.awgMode||prepare(this)!=null||systemAlwaysOn()||systemLockdown()||!AwgSession.available(this)){
                stopTunnel("AmneziaWG: нет профиля, разрешения или доступного ядра");return START_NOT_STICKY;
            }
            if(wantsRelayHop()){stopTunnel("Relay: AmneziaWG использует UDP и несовместим");return START_NOT_STICKY;}
            worker.execute(()->startAmnezia(profile,-1,false));
            return START_NOT_STICKY;
        }
        if(app.specialVpn()&&started&&systemAlwaysOn()){
            stopTunnel(app.specialVpnLabel()+": Always-on не поддерживается в экспериментальном режиме");
            return START_NOT_STICKY;
        }
        if(app.specialVpn()&&started&&action!=null&&!DISCONNECT.equals(action)&&!SERVICE_INTERFACE.equals(action)
                &&!(app.awgMode&&(SPEED.equals(action)||CANCEL_SPEED.equals(action)))){
            app.refresh();return START_NOT_STICKY;
        }
        boolean systemRequest=action==null||SERVICE_INTERFACE.equals(action);
        boolean stickyRestart=intent==null&&stickySystemSession();
        if(systemRequest){
            boolean prepared=prepare(this)==null;
            android.util.Log.i("IglaConnect","ALWAYS_ON_REQUEST explicit="+SERVICE_INTERFACE.equals(action)+" reported="+app.systemAlwaysOn+" prepared="+prepared+" supported="+BuildConfig.SINGLE_APK_TUN+" sticky="+stickyRestart+" flags="+flags);
            if(!AlwaysOnPolicy.systemStart(action,BuildConfig.SINGLE_APK_TUN,app.systemAlwaysOn,prepared,stickyRestart)){
                if(!started)stopSelf();
                return START_NOT_STICKY;
            }
            if(started){
                app.refresh();
                getSystemService(NotificationManager.class).notify(NOTIFICATION,notification(app.detail));
                return START_STICKY;
            }
            if(ConnectionMode.noVpnEnabled(this)){
                started=true;
                startForeground(NOTIFICATION,notification("noVPN"));
                stopTunnel("noVPN: автоматический запуск удалённого VPN отключён");
                return START_NOT_STICKY;
            }
            // Android has selected this VPN. Never substitute a browsed or
            // unrelated profile for the last verified stable identity.
            int saved=app.alwaysOnProfileIndex();
            if(saved<0){
                android.util.Log.w("IglaConnect","ALWAYS_ON_NO_VERIFIED_PROFILE count="+app.profiles.size());
                started=true;
                startForeground(NOTIFICATION,notification("Always-on: нет сохранённого сервера"));
                stopTunnel("Always-on: сначала подключите выбранный сервер вручную");
                return START_NOT_STICKY;
            }
            systemBootstrap=SERVICE_INTERFACE.equals(action)||stickyRestart;
            bootstrapFailures=0;
            app.select(saved);
            app.update(State.STARTING,"Android Always-on · восстановление");
            android.util.Log.i("IglaConnect","ALWAYS_ON_SYSTEM_START lockdown="+app.systemLockdown);
            intent=new Intent(this,TunnelService.class).setAction(CONNECT);
        }
        boolean pendingLaunch=CONNECT.equals(action)||AUTO_CONNECT.equals(action)||SCAN.equals(action)||CHECK.equals(action)||SWITCH.equals(action);
        if(REPLACE_PENDING.equals(action)||(pendingLaunch&&app.pendingHandoffTarget!=null)){
            if(app.pendingHandoffTarget==null||app.state!=State.STOPPING)
                return started&&!stopping&&app.systemAlwaysOn?START_STICKY:START_NOT_STICKY;
            if(started){
                android.util.Log.i("IglaConnect","CONNECT_HANDOFF_REQUEST");
                if(!stopping)stopTunnel(null,scanning?"Проверка приостановлена":"Подключение отменено");
            }else if(!stopping){
                String target=app.pendingHandoffTarget;
                app.pendingHandoffTarget=null;
                launchHandoffTarget(target);
            }
            return START_NOT_STICKY;
        }
        if(DISCONNECT.equals(action)&&app.pendingHandoffTarget!=null){
            app.pendingHandoffTarget=null; // explicit stop wins over pending selection
            if(!stopping)stopTunnel(null);
            return START_NOT_STICKY;
        }
        if(intent!=null&&DISCONNECT.equals(intent.getAction())&&app.systemAlwaysOn&&started&&!scanning){
            app.refresh();
            return START_STICKY;
        }
        if(intent!=null&&(SCAN.equals(intent.getAction())||CHECK.equals(intent.getAction()))&&app.systemAlwaysOn){
            if(!started){app.fail("Отключите Always-on в настройках Android перед автономной проверкой");stopSelf();}
            else app.refresh();
            return started?START_STICKY:START_NOT_STICKY;
        }
        if(intent!=null&&REFRESH_GATEWAY.equals(intent.getAction())){
            refreshGatewayAttachment();if(!started)stopSelf();
            return started&&app.systemAlwaysOn?START_STICKY:START_NOT_STICKY;
        }
        if(intent!=null&&SHARE_START.equals(intent.getAction())){
            startSharing(intent.getStringExtra("lan"),intent.getIntExtra("port",ShareGateway.DEFAULT_PORT),intent.getBooleanExtra("udp",false));
            if(!started)stopSelf();
        }else if(intent!=null&&SHARE_STOP.equals(intent.getAction())){
            stopSharing();if(!started)stopSelf();
        }else if(intent!=null&&SHARE_REVOKE.equals(intent.getAction())){
            ShareGateway g=sharing;if(g!=null)g.revoke(intent.getStringExtra("client"));
            if(!started)stopSelf();
        }else if(intent!=null && CANCEL_SPEED.equals(intent.getAction())) {
            if(app.state==State.ACTIVE && measuringSpeed) {
                cancelSpeed();
                app.report="Замер отменён · VPN подключён";
                app.refresh();
            }
        } else if (intent != null && SPEED.equals(intent.getAction())) {
            if(app.state==State.ACTIVE) beginSpeed(true);
            else if(!started) stopSelf();
        } else if (intent != null && SWITCH.equals(intent.getAction()) && started && !stopping) {
            invalidateAttached();stopSharing();cancelHealth();
            cancelSpeed();
            if(ConnectionMode.noVpnEnabled(this)){
                restartMode=true;app.modeRestartPending=true;stopTunnel(null);
                return START_NOT_STICKY;
            }
            int next = app.selected;
            int previous = app.active;
            if(next<0 || next>=app.profiles.size() || previous<0 || previous>=app.profiles.size()) {
                stopTunnel("Некорректное переключение"); return START_NOT_STICKY;
            }
            Profile target = app.profiles.get(next);
            if(!NodeType.vpn(target)){stopTunnel("Выберите VPN-сервер");return START_NOT_STICKY;}
            String requestedMode=intent.getStringExtra(EXTRA_ENGINE_MODE);
            worker.execute(() -> switchTunnel(next, previous, target, requestedMode));
        } else if (intent == null || (!CONNECT.equals(intent.getAction()) && !AUTO_CONNECT.equals(intent.getAction()) && !CHECK.equals(intent.getAction()) && !SCAN.equals(intent.getAction()))) {
            stopTunnel(null, scanning ? (app.checkpointScan()?"Проверка приостановлена · прогресс сохранён":"Проверка отменена · непроверенные сохранены · удалённые в резервной копии") : null);
        } else if (!started && !stopping) {
            startRequested(intent);
        }
        // Continuous foreground service: let Android restore the service itself.
        boolean keep=(systemBootstrap||app.systemAlwaysOn)&&started&&!stopping&&!scanning;
        android.util.Log.i("IglaConnect","VPN_START_RESULT sticky="+keep+" id="+id);
        return keep?START_STICKY:START_NOT_STICKY;
    }

    // Invoked on the main thread after the previous scan worker has fully unwound.
    private void startRequested(Intent intent) {
        if(ConnectionMode.noVpnEnabled(this)){
            if(systemAlwaysOn()||systemLockdown()||prepare(this)!=null){
                started=true;
                startForeground(NOTIFICATION,notification("Локальная маршрутизация"));
                stopTunnel("noVPN: отключите Always-on / блокировку VPN и проверьте разрешение");
                return;
            }
            startModeAfterStop();
            return;
        }
        started = true;
        try {
            startForeground(NOTIFICATION, notification("Проверка сервера…"));
            if (prepare(this) != null || app.profiles.isEmpty()) {
                stopTunnel("Нет разрешения VPN или выбранного сервера");
            } else {
                if (SCAN.equals(intent.getAction())) {
                    scanning = true;
                    routing=RoutingSettings.defaults();
                    requestedRouting=routing;countryNotice="";
                    loadSearchSettings();
                    double minimum = intent.getDoubleExtra("minimum", 2.0);
                    if (!Double.isFinite(minimum) || minimum < 0.1 || minimum > 1000)
                        throw new IllegalArgumentException("speed threshold");
                    long maxPing=intent.getLongExtra("maximum_ping",ScanPolicy.DEFAULT_MAX_PING_MS);
                    if(maxPing<1 || maxPing>60000) throw new IllegalArgumentException("ping threshold");
                    java.util.List<Profile> original = new java.util.ArrayList<>(app.profiles);
                    boolean throughTun=intent.getBooleanExtra("scan_tun",false);
                    // The selected transport, resolved in loadSearchSettings, owns ByeDPI.
                    boolean deleteBad=intent.getBooleanExtra("scan_delete_bad",true);
                    ScanTimeouts limits=new ScanTimeouts(intent.getIntExtra("scan_https_seconds",ScanTimeouts.DEFAULT.https),intent.getIntExtra("scan_speed_seconds",ScanTimeouts.DEFAULT.speed));
                    java.util.Set<String> retryTargets=new java.util.LinkedHashSet<>(app.hy2RetryTargets);
                    app.hy2RetryTargets.clear();hy2RetryScan=!retryTargets.isEmpty();
                    offerHy2Scan=intent.getBooleanExtra("scan_hy2_auto_insecure",false)&&!hy2RetryScan;
                    app.hy2ScanFailures.clear();app.hy2ScanOfferReady=false;app.hy2ConnectOffer=null;
                    if(hy2RetryScan&&!app.hy2RetryAvailable())throw new IllegalStateException("Сеть или параметры проверки изменились");
                    java.util.Set<String> scope=app.pendingScanScope;app.pendingScanScope=null;
                    if(intent.getBooleanExtra("scan_scoped",false)&&scope==null)throw new IllegalStateException("Область проверки потеряна");
                    java.util.Map<String,ScanPolicy.Result> completed=app.beginScan(minimum,maxPing,throughTun,deleteBad,intent.getBooleanExtra("scan_resume",false),limits,scanByeDpi,scope);
                    scanNetwork=app.checkpointNetwork();scanOwner=app.scanOwner();
                    java.util.List<ProfileList.ScanItem> plan=ProfileList.scanPlan(original,app.groupOrder(),hy2RetryScan?retryTargets:scanOwner.scope());
                    if(hy2RetryScan){
                        plan=new java.util.ArrayList<>(plan);

                        if(plan.isEmpty())throw new IllegalStateException("Нет серверов для повторной проверки");
                        app.retryProgress(plan.size());
                    }
                    final java.util.List<ProfileList.ScanItem> scanPlan=plan;
                    worker.execute(() -> scanAll(original,scanPlan,minimum,maxPing,throughTun,deleteBad,completed,limits));
                } else {
                    int index = app.selected;
                    Profile profile = app.profiles.get(index);
                    if(!NodeType.vpn(profile)){stopTunnel("Выберите VPN-сервер");return;}
                    boolean checkOnly = CHECK.equals(intent.getAction());
                    searchSession=false;
                    if(checkOnly){routing=RoutingSettings.defaults();requestedRouting=routing;loadSearchSettings();}
                    if(profile.isAwg()&&!AUTO_CONNECT.equals(intent.getAction())){
                        if(checkOnly&&searchAwgUnsupported()){stopTunnel("AmneziaWG: выбранный транспортный пресет проверки несовместим; выберите пресет без дополнительных настроек");return;}
                        if(!checkOnly&&SettingsRepository.forServer(this,profile).chain().enabled){stopTunnel("Цепочка: AmneziaWG использует UDP и несовместим");return;}
                        if(!checkOnly&&wantsRelayHop()){stopTunnel("Relay: AmneziaWG использует UDP и несовместим");return;}
                        if(!checkOnly&&ConnectionMode.read(this)==ConnectionMode.HYBRID){stopTunnel("AmneziaWG: гибридный режим пока не поддерживается");return;}
                        worker.execute(()->startAmnezia(profile.awg(),index,checkOnly));return;
                    }
                    SettingsRepository settings=checkOnly?new SettingsRepository(this):SettingsRepository.forServer(this,profile);
                    if(!checkOnly)liveTransportId=settings.transportId();
                    routing=checkOnly || !BuildConfig.SINGLE_APK_TUN ? RoutingSettings.defaults():settings.effectiveRouting();
                    requestedRouting=routing;countryNetwork=null;countryCode="";countryCheckedAt=0;countryNotice="";
                    if(!checkOnly){dns=!BuildConfig.SINGLE_APK_TUN ? DnsSettings.defaults():settings.dns().livePolicy();
                        connection=!BuildConfig.SINGLE_APK_TUN ? ConnectionSettings.defaults():settings.connection();}
                    recovery=checkOnly || !BuildConfig.SINGLE_APK_TUN ? RecoverySettings.defaults():settings.recovery();
                    if(!checkOnly)chain=!BuildConfig.SINGLE_APK_TUN ? ChainSettings.defaults():settings.chain();
                    chainEntries=chain.entries(app.profiles);
                    if(!checkOnly&&chain.enabled&&chainEntries.isEmpty())throw new IllegalArgumentException("Сервер цепочки отсутствует");
                    dns.validate(routing);
                    if(!checkOnly)connection.validateDns(dns);
                    if(AUTO_CONNECT.equals(intent.getAction())){
                        java.util.List<Profile> profiles=new java.util.ArrayList<>(app.profiles);
                        java.util.List<Integer> plan=settings.balance().plan(profiles.size(),index,app.freshScanResults());
                        if(!BuildConfig.SINGLE_APK_TUN||plan.isEmpty())stopTunnel("Нет результатов массовой проверки");
                        else worker.execute(()->connectBalanced(profiles,plan));
                    }else {
                        final boolean manualHandoff=intent.getBooleanExtra(MANUAL_HANDOFF,false);
                        worker.execute(() -> startTunnel(index, profile, checkOnly,manualHandoff));
                    }
                }
            }
        } catch (RuntimeException e) {
            stopTunnel("Android не разрешил запуск VPN · " + e.getClass().getSimpleName());
        }
    }

    private void launchHandoffTarget(String identity){
        int index=-1;
        if(identity!=null)for(int i=0;i<app.profiles.size();i++){
            if(identity.equals(ProfileList.identity(app.profiles.get(i)))){index=i;break;}
        }
        if(index<0||GatewaySharingService.blocksVpn(this)||prepare(this)!=null){
            stopping=true;
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            app.fail(index<0?"Выбранный сервер больше не доступен":"Подключение к выбранному серверу недоступно");
            return;
        }
        app.active=-1;app.activeEngine="";app.activeHostTun=false;
        current=null;activeAdapter=null;bootstrapFailures=0;
        app.select(index);
        if(ConnectionMode.read(this).localSession()){startModeAfterStop();return;}
        app.awgMode=false;app.byeDpiMode=false;app.actualConnectionMode="";
        app.update(State.STARTING,"Проверка выбранного сервера…");
        android.util.Log.i("IglaConnect","CONNECT_HANDOFF_START");
        startRequested(new Intent(this,TunnelService.class).setAction(CONNECT).putExtra(MANUAL_HANDOFF,true));
    }

    private void startModeAfterStop(){
        searchSession=false;
        app.active=-1;app.activeEngine="";app.activeHostTun=false;app.actualConnectionMode="";
        app.report="";app.awgLatency=-1;app.byeDpiUdpNoticePending=false;
        app.awgMode=false;app.pendingByeDpi=null;
        app.byeDpiMode=ConnectionMode.read(this).localSession();
        if(!app.byeDpiMode){
            app.update(State.STARTING,"Проверка выбранного сервера…");
            startRequested(new Intent(this,TunnelService.class).setAction(CONNECT).putExtra(MANUAL_HANDOFF,true));return;
        }
        started=true;
        app.update(State.STARTING,ConnectionMode.read(this).label+" · подключение");
        startForeground(NOTIFICATION,notification(app.detail));
        final Profile selected=!ConnectionMode.noVpnEnabled(this)&&app.selected>=0&&app.selected<app.profiles.size()?app.profiles.get(app.selected):null;
        final String mode=app.engines.mode();
        worker.execute(()->{
            try{
                awaitOrdinary();
                if(stopping||systemAlwaysOn()||systemLockdown()||prepare(this)!=null)throw new IOException("ByeDPI: VPN недоступен");
                startStandaloneByeDpi(ByeDpiStandalone.requested(this,selected,mode));
            }catch(Exception | LinkageError failure){
                if(!stopping)app.main.post(()->stopTunnel("ByeDPI · "+byeDpiError(failure)));
            }
        });
    }

    private Notification notification(String text) {
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = app.systemAlwaysOn
                ?PendingIntent.getActivity(this,1,new Intent(android.provider.Settings.ACTION_VPN_SETTINGS),PendingIntent.FLAG_IMMUTABLE)
                :PendingIntent.getService(this,1,new Intent(this,TunnelService.class).setAction(DISCONNECT),PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle(getString(R.string.app_name))
                .setContentText(text).setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
                .addAction(new Notification.Action.Builder(null, app.systemAlwaysOn?"Настройки VPN":getString(R.string.disconnect), stop).build()).build();
    }

    private static final class VerificationFailure extends Exception {
        VerificationFailure(String stage, Checks.Result result) {
            super(stage + " · " + (result.errors.isEmpty() ? "нет ответа" : result.errors));
        }
    }

    private static final class ConnectionFailure extends Exception {
        final boolean networkOnly;
        final Profile certProfile;
        ConnectionFailure(String diagnostic,boolean networkOnly) {this(diagnostic,networkOnly,null);}
        ConnectionFailure(String diagnostic,boolean networkOnly,Profile certProfile) { super(diagnostic); this.networkOnly=networkOnly;this.certProfile=certProfile; }
    }
    private static String safeReason(Throwable failure) {
        for(Throwable t=failure;t!=null;t=t.getCause()){
            if(t instanceof pro.igla.tunspeed.TunDownload.DiagnosticFailure)return Checks.reason(t)+" · "+t.getMessage();
            if(t.getCause()==t||t.getCause()==failure)break;
        }
        return failure instanceof VerificationFailure || failure instanceof ConnectionFailure
                ? failure.getMessage() : Checks.reason(failure);
    }
    private static boolean noConnection(Throwable failure) {
        return failure instanceof ConnectionFailure ? ((ConnectionFailure)failure).networkOnly
                : Checks.isNetworkFailure(safeReason(failure));
    }

    // Java-only, VPN-bound HTTPS requests can be cancelled without waiting
    // for remote reads or DNS. Native start/stop stays on the serial worker.
    private <T> T routedRequest(java.util.concurrent.Callable<T> request) throws Exception {
        return routedRequest(request,0);
    }
    private <T> T routedRequest(java.util.concurrent.Callable<T> request,long maxWaitMs) throws Exception {
        if(stopping) throw new IOException("cancelled");
        long deadline=maxWaitMs>0?android.os.SystemClock.elapsedRealtime()+maxWaitMs:Long.MAX_VALUE;
        java.util.concurrent.FutureTask<T> task=new java.util.concurrent.FutureTask<>(request);
        activeRoutedRequest=task;
        Thread thread=new Thread(task,"igla-routed-request");
        thread.setDaemon(true);
        try {
            if(stopping) throw new IOException("cancelled");
            thread.start();
            while(!stopping) {
                long left=deadline-android.os.SystemClock.elapsedRealtime();
                if(left<=0) throw new java.net.SocketTimeoutException("speed timeout");
                try { return task.get(Math.min(100,left),java.util.concurrent.TimeUnit.MILLISECONDS); }
                catch(java.util.concurrent.TimeoutException waiting) { }
                catch(java.util.concurrent.ExecutionException failed) {
                    Throwable cause=failed.getCause();
                    if(cause instanceof Exception) throw (Exception)cause;
                    if(cause instanceof LinkageError) throw (LinkageError)cause;
                    throw new IOException("routed request failed",cause);
                }
            }
            throw new IOException("cancelled");
        } finally {
            if(!task.isDone()) task.cancel(true);
            if(activeRoutedRequest==task) activeRoutedRequest=null;
        }
    }

    private void stage(State state, String detail) {
        app.main.post(() -> {
            if (!stopping && app.state == state) app.update(state, detail);
        });
    }

    private Checks.Result requireVerified(Checks.Result result, String stage) throws VerificationFailure {
        if (result.ms < 0 || stopping) throw new VerificationFailure(stage, result);
        return result;
    }

    private Checks.Result sessionPreflight(String config) throws Exception {
        core.startPreflight(config);
        try {
            return core.verify(() -> stopping);
        } finally {
            core.stop();
        }
    }

    // The Xray host UID is excluded from TUN. Do not claim an app-UID probe
    // verifies Xray user traffic; independent external-UID QA covers that path.
    private String verifyTraffic(State state) throws Exception {
        if (activeAdapter.usesHostTun() && !BuildConfig.SINGLE_APK_TUN) return "TUN не проверен";
        stage(state, "Проверка обычного HTTPS через TUN…");
        TunTraffic traffic = new TunTraffic(this, () -> stopping);
        Checks.Result routed=routedRequest(traffic::verify);
        if(routed.ms<0 && BuildConfig.SINGLE_APK_TUN && activeAdapter.usesHostTun())
            routed=new Checks.Result(-1,"Исходящее соединение работает; отказ TUN/DNS\n"+routed.errors+"\n"+core.connectionDiagnostic(),routed.valid);
        Checks.Result result = requireVerified(routed, "TUN не пропускает HTTPS");
        final String evidence="Диагностика задержки · обычный VPN · "+activeAdapter.name()+" · TUN "+result.ms+" мс\n"+traffic.probeTrace();
        android.util.Log.i("IglaConnect",evidence);
        return "TUN · " + result.ms + " мс";
    }

    // Automatic measurement is independent of the serialized connection lifecycle.
    private void beginSpeed(boolean manual) {
        if(!started || stopping || app.state!=State.ACTIVE || measuringSpeed
                || app.active<0) return;
        final int measuredIndex=app.active;
        measuringSpeed=true;
        app.speedChecking=true;
        final long token=++speedGeneration;
        final boolean host=app.activeHostTun;
        final boolean combined=connectionByeDpi!=null&&!app.byeDpiMode;
        final int bytes=manual?TunTraffic.MANUAL_BYTES:TunTraffic.AUTO_BYTES;
        if(combined)app.connectedSpeeds.remove(measuredIndex);
        app.report=(usesSpeedProxy(host,combined)?"Измерение через прокси (":"Измерение через TUN (")+(bytes/1024)+" КиБ)"
                +" · #"+(measuredIndex+1)+"…";
        app.refresh();
        speedTask=speedWorker.submit(()->measureActiveSpeed(token,host,combined,measuredIndex,bytes));
    }

    private void cancelSpeed() {
        speedGeneration++;
        java.util.concurrent.Future<?> task=speedTask;
        speedTask=null;
        if(task!=null) task.cancel(true);
        XrayScanProxy proxy=activeSpeedProxy;
        if(proxy!=null) proxy.cancel();
        measuringSpeed=false;
        app.speedChecking=false;
        app.report="";
    }

    // Old Xray excludes our UID from TUN; only its authenticated live proxy can measure this app safely.
    private boolean usesSpeedProxy(boolean host,boolean combined) {
        return !combined&&(routing.custom()||dns.enabled||(host&&!BuildConfig.SINGLE_APK_TUN));
    }

    private void measureActiveSpeed(long token,boolean host,boolean combined,int measuredIndex,int bytes) {
        String detail;
        double measuredSpeed=-1;
        final boolean proxySpeed=usesSpeedProxy(host,combined);
        String path=(app.awgMode?"AmneziaWG":host?"Xray":"sing-box")+(combined?" + ByeDPI · TUN":
            proxySpeed?" · прокси":" · TUN");
        java.util.function.BooleanSupplier cancelled=()->stopping || speedGeneration!=token;
        try {
            if(cancelled.getAsBoolean()) return;
            double speed;
            if(proxySpeed) {
                XrayScanProxy probe=activeSpeedProxy;
                if(probe==null) throw new IOException("Диагностический прокси недоступен");
                speed=probe.download(bytes,cancelled);
            } else {
                // A failed download is not proof of a failed VPN. No redundant
                // latency probe before an explicit download.
                speed=new TunTraffic(this,cancelled).download(bytes);
            }
            measuredSpeed=speed;
            detail=path+" · загрузка "+TunTraffic.speedLabel(speed);
        } catch (Exception | LinkageError failure) {
            // A failed speed provider does not indicate a broken connection.
            // Keep the diagnostics out of the user-facing connection journal.
            android.util.Log.i("IglaScan","active speed unavailable · "+path+" · "+safeReason(failure)
                +(proxySpeed&&activeSpeedProxy!=null?" · "+activeSpeedProxy.speedDiagnostic():""));
            detail="Скорость —";
        }
        final String result=detail;
        final double mbps=measuredSpeed;
        app.main.post(()->{
            if(cancelled.getAsBoolean() || app.state!=State.ACTIVE || app.active!=measuredIndex) return;
            measuringSpeed=false;
            app.speedChecking=false;
            app.report=result+" · #"+(measuredIndex+1);
            app.recordSpeed(measuredIndex,mbps);
            app.refresh();
        });
    }

    private void ensureOrdinaryNetwork() throws IOException {
        android.net.ConnectivityManager cm = getSystemService(android.net.ConnectivityManager.class);
        android.net.Network n = cm.getActiveNetwork();
        android.net.NetworkCapabilities caps = n == null ? null : cm.getNetworkCapabilities(n);
        // Lockdown can hide the ordinary default from this VPN provider
        // before the TUN exists. Only our own system lockdown can authorize
        // this narrowly scoped core bootstrap, never a foreign VPN.
        if(n==null&&(systemLockdown()||systemBootstrap)&&!scanning&&prepare(this)==null){
            android.net.Network unique=null;
            for(android.net.Network candidate:cm.getAllNetworks()){
                android.net.NetworkCapabilities c=cm.getNetworkCapabilities(candidate);
                if(c==null||!c.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||
                   !c.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)||
                   c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN))continue;
                if(unique!=null){unique=null;break;}
                unique=candidate;
            }
            n=unique;caps=n==null?null:cm.getNetworkCapabilities(n);
        }
        if (caps == null || !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                || !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                || caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("scan needs ordinary network");
        if(scanning&&!scanNetwork.isEmpty()&&!ScanNetwork.matches(scanNetwork,ScanNetwork.current(this)))
            throw new IOException("scan network changed");
        ordinaryNetwork=n;
    }

    // Endpoint DNS bootstrap is restricted to the underlying network captured
    // before establishing our VPN; do not bypass another VPN.
    android.net.Network coreUnderlyingNetwork() throws IOException {
        android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
        if(tun==null) ensureOrdinaryNetwork();
        android.net.Network n=ordinaryNetwork;
        android.net.NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
        if(stopping || caps==null || !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                || !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                || caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("core underlying network unavailable");
        return n;
    }

    // No engine owns the original TUN. For a cross-engine handoff establish
    // the replacement before closing the old descriptor. Only one consumer.
    boolean hasEngineTun() { return tun != null; }
    boolean needsAppOwner() { return routing.hasAppRules(); }
    synchronized int engineTun(Builder builder, boolean host) throws IOException {
        if (stopping) throw new IOException("cancelled");
        if (tun != null && tunHost == host) return tun.fd();
        TunLease old=tun;
        try {
            if(udpRouteCheck!=null)builder.addAllowedApplication(getPackageName());
            else if(routing.apps==RoutingSettings.Apps.INCLUDE) {
                builder.addAllowedApplication(getPackageName());
                for(String pkg:routing.packages) builder.addAllowedApplication(pkg);
            } else if(routing.apps==RoutingSettings.Apps.EXCLUDE) {
                for(String pkg:routing.packages) builder.addDisallowedApplication(pkg);
            }
        } catch(android.content.pm.PackageManager.NameNotFoundException missing) {
            throw new IOException("Приложение из правила не установлено");
        }
        tun=TunLease.establish(builder);
        tunHost=host;
        if(old!=null) old.close();
        return tun.fd();
    }
    private int hostTun() throws Exception {return hostTun(false);}
    private int hostTun(boolean combined) throws Exception {
        Builder builder=new Builder().setSession(getString(R.string.app_name)).setMtu(connection.mtu)
                .addAddress("10.83.0.2", 30).addRoute("0.0.0.0", 0)
                .addAddress("fd83:1::2", 126).addRoute("::", 0);
        // Custom DNS is served by Xray's DNS outbound, not by an external
        // resolver address advertised to Android. Port 53 is intercepted in-core.
        if(dns.enabled||DnsManager.combinedDefaultDoh(combined,true,dns)) builder.addDnsServer(DnsManager.XRAY_TUN_DNS);
        else builder.addDnsServer("1.1.1.1").addDnsServer("1.0.0.1");
        if(!BuildConfig.SINGLE_APK_TUN) builder.addDisallowedApplication(getPackageName());
        if(combined) builder.setUnderlyingNetworks(new android.net.Network[]{coreUnderlyingNetwork()});
        return engineTun(builder,true);
    }

    private static String byeDpiError(Throwable failure){
        if(failure instanceof ByeDpiPresets.MissingSni)return ByeDpiPresets.MISSING_SNI;
        StringBuilder out=new StringBuilder();
        for(Throwable t=failure;t!=null&&out.length()<4096;t=t.getCause()){
            if(out.length()>0)out.append(" <- ");
            out.append(t.getClass().getSimpleName()).append(": ").append(String.valueOf(t.getMessage()));
            if(t.getCause()==t)break;
        }
        return out.toString();
    }
    /** A local-only TUN never compiles or starts a remote VPN profile. */
    private void startLocalRoutes(ByeDpiStandalone.Request request){
        if(ConnectionMode.noVpnEnabled(this)){
            List<String> failures=new ArrayList<>();
            for(String engine:app.engines.noVpnCandidates()){
                if(stopping||cleanupFailed)break;
                try{
                    if(EngineManager.HEV.equals(engine))startIndependentNoVpn(request);
                    else startCoreLocalRoutes(request,engine);
                    return;
                }catch(Exception|LinkageError failure){
                    String detail="noVPN · "+engine+" · "+byeDpiError(failure);
                    failures.add(detail);
                    app.main.post(()->app.error(detail));
                    try{
                        closeScanSession();
                        closeRelayHop();closeByeDpiHop();
                    }catch(Exception|LinkageError cleanup){
                        cleanupFailed=true;break;
                    }
                }
            }
            if(!stopping)app.main.post(()->stopTunnel(failures.isEmpty()?"noVPN: движок недоступен":String.join(" · ",failures)));
            return;
        }
        String engine=EngineManager.AUTO.equals(request.engineMode)?
            (app.engines.available(EngineManager.SING)?EngineManager.SING:EngineManager.XRAY):request.engineMode;
        try{startCoreLocalRoutes(request,engine);}
        catch(Exception|LinkageError failure){
            if(!stopping)app.main.post(()->stopTunnel(request.mode.label+" · "+byeDpiError(failure)));
        }
    }
    private void startCoreLocalRoutes(ByeDpiStandalone.Request request,String engine)throws Exception{
            final boolean noVpn=ConnectionMode.noVpnEnabled(this);
            SettingsRepository repo=new SettingsRepository(this);
            routing=ConnectionMode.localRouting(this,repo.routing());requestedRouting=routing;
            if(!RoutingPresetEditor.editable(routing.mode))throw new IOException("Выберите пользовательский или страновой пресет");
            connection=repo.connection();dns=repo.dns().livePolicy();
            dns.validate(routing);connection.validateDns(dns);
            awaitOrdinary();
            android.net.Network network=coreUnderlyingNetwork();
            if(!ScanNetwork.matches(request.network,ScanNetwork.current(this)))throw new IOException("Сеть изменилась");
            ByeDpiUdpPolicy policy=connection.allowUdp?request.udp:ByeDpiUdpPolicy.BLOCK;
            final boolean localUdp=request.mode==ConnectionMode.LOCAL_DPI&&connection.allowUdp&&(policy==ByeDpiUdpPolicy.BYEDPI||routing.usesDefaultByeDpiUdp());
            int port=0;
            final int udpCount=ByeDpiUdpStrategy.read(ByeDpiCatalog.prefs(this));
            if(request.mode==ConnectionMode.LOCAL_DPI&&(routing.usesDefaultByeDpi()||(localUdp&&udpCount==ByeDpiUdpStrategy.SHARED))){
                ByeDpiScanner.Strategy manual=ByeDpiPresets.resolve(
                    ByeDpiPresets.selected(ProfileCatalog.preset(this,ProfileCatalog.Use.BYEDPI)),
                    request.hosts.isEmpty()?"":request.hosts.get(0));
                port=manual==null?openVerifiedByeDpiHop(request.strategy,request.hosts,request.network,network,State.STARTING,localUdp&&udpCount==ByeDpiUdpStrategy.SHARED):
                    openManualByeDpiHop(manual,request.hosts,network,State.STARTING,true,localUdp&&udpCount==ByeDpiUdpStrategy.SHARED);
            }
            final ByeDpiScanner hop=connectionByeDpi;
            final int udpPort=localUdp?(udpCount==ByeDpiUdpStrategy.SHARED?port:openIndependentUdp(udpCount,network,State.STARTING)):0;
            final ByeDpiRuleHops ruleHops=request.mode==ConnectionMode.LOCAL_DPI?openRuleHops(network,State.STARTING):null;
            // A loopback profile provides only the native TUN template.
            // When no local hop is needed, remove the SOCKS outbound before starting the core.
            boolean useRelay=(ConnectionMode.whitelistEnabled(this)||ConnectionMode.noVpnEnabled(this)&&request.mode==ConnectionMode.DIRECT)&&!"off".equals(RelaySettings.localMode(this));
            boolean relayUdp=false;
            if(useRelay){
                if(routing.domainStrategy==RoutingSettings.DomainStrategy.IP_IF_NON_MATCH)throw new IOException("IPIfNonMatch недоступен при локальном выходе");
                RelaySettings cfg=attachLocalRelay(network);
                relayUdp=cfg.udp&&connection.allowUdp;
                if(relayUdp&&ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(this))==ByeDpiUdpPolicy.VPN)policy=ByeDpiUdpPolicy.VPN;
            }
            Profile template=useRelay?connectionRelay.vpnEntry():Profile.parse("socks://127.0.0.1:"+(port>0?port:1)+"#LocalRoutes");
            EngineManager.ScanSelection choices=app.engines.connectSelection(template,engine);
            if(choices.candidates.size()!=1)throw new IOException("Локальная маршрутизация: ядро недоступно");
            EngineManager.Candidate candidate=choices.candidates.get(0);
            boolean xray=candidate.engine.usesHostTun();
            if(routing.hasAppRules()&&android.os.Build.VERSION.SDK_INT<29)throw new IOException("Правила приложений требуют Android 10+");
            if(routing.hasAppRules()&&xray&&!XrayAppRouting.available())throw new IOException(XrayAppRouting.UNSUPPORTED);
            if(!routing.supports(xray)||!noVpn&&!dns.supports(xray))throw new IOException("Настройки DNS / маршрутизации несовместимы с ядром");
            org.json.JSONObject base=new org.json.JSONObject(candidate.config);
            if(!useRelay&&port==0){
                base.put("outbounds",new org.json.JSONArray().put(new org.json.JSONObject()
                    .put("tag","proxy").put(xray?"protocol":"type",xray?"freedom":"direct")));
            }
            if(useRelay&&!xray){
                org.json.JSONObject outbound=base.getJSONArray("outbounds").getJSONObject(0);
                if(relayUdp)outbound.remove("network");else outbound.put("network","tcp");
            }
            GeoStore.Snapshot geo=GeoStore.needed(routing)?GeoStore.open(this):null;
            String config=RoutingManager.compile(base.toString(),xray,routing,geo,port,policy,useRelay,udpPort,ruleHops,useRelay&&!relayUdp);
            // With VPN disabled DNS reaches its configured resolver through the local path.
            // The remote VPN rules themselves are explicitly rejected.
            final DnsSettings.Endpoint operatorDns=DnsManager.ordinaryEndpoint(this,network);
            if(dns.enabled){
                config=DnsManager.compileLocal(config,xray,routing,dns,geo,operatorDns,
                    request.mode==ConnectionMode.LOCAL_DPI?RoutingSettings.Action.BYEDPI:RoutingSettings.Action.DIRECT,
                    port>0?"byedpi":null);
            }else{
                config=DnsManager.compileLive(config,xray,routing,dns,geo,true,true,operatorDns,request.mode==ConnectionMode.LOCAL_DPI);
                config=DnsManager.standaloneOperatorDns(config,xray,operatorDns);
            }
            config=ConnectionSettings.compile(config,xray,connection);
            if(noVpn&&!xray){
                // Native sing-box rejects a DNS detour to a bare direct outbound.
                org.json.JSONObject root=new org.json.JSONObject(config);
                org.json.JSONArray outs=root.getJSONArray("outbounds");
                java.util.Set<String> directTags=new java.util.HashSet<>();
                for(int i=0;i<outs.length();i++){
                    org.json.JSONObject out=outs.getJSONObject(i);
                    if("direct".equals(out.optString("type")))directTags.add(out.optString("tag"));
                }
                org.json.JSONArray servers=root.getJSONObject("dns").getJSONArray("servers");
                for(int i=0;i<servers.length();i++){
                    org.json.JSONObject server=servers.getJSONObject(i);
                    if(directTags.contains(server.optString("detour")))server.remove("detour");
                }
                config=root.toString();
            }
            if(stopping||cleanupFailed||prepare(this)!=null)throw new IOException("Подключение отменено");
            if(hop!=null)hop.requireUnderlyingNetwork(network);
            activeAdapter=candidate.engine;
            long token=++sessionGeneration;
            final java.util.concurrent.atomic.AtomicBoolean ready=new java.util.concurrent.atomic.AtomicBoolean(false);
            core=candidate.engine.open(this,()->app.main.post(()->{
                if(ready.get()&&sessionGeneration==token&&!stopping&&app.byeDpiMode)stopTunnel("Локальный TUN остановлен");
            }),code->{});
            stage(State.STARTING,request.mode.label+" · создание TUN");
            if(stopping)throw new IOException("Подключение отменено");
            DnsDiagnostics.Snapshot dnsSnapshot=DnsDiagnostics.capture(config,xray,dns);
            app.lastDnsAttempt=dnsSnapshot;
            core.start(config,xray?hostTun(true):-1);
            if(stopping||!core.isRunning()||tun==null)throw new IOException("TUN не установлен");
            app.liveDnsSnapshot=dnsSnapshot;
            routedRequest(()->new TunTraffic(this,()->stopping).awaitVpn());
            if(noVpn&&request.mode==ConnectionMode.LOCAL_DPI&&!request.hosts.isEmpty()){
                ByeDpiStandalone.LocalVerification verified=routedRequest(
                    ()->ByeDpiStandalone.verifyLocalRouted(this,request.hosts,()->stopping||core==null||!core.isRunning()),
                    120000L);
                if(verified.passed==0)throw new IOException("HTTPS не подтверждён");
            }
            if(hop!=null){
                hop.requireUnderlyingNetwork(network);
                hop.watchHopExit(()->app.main.post(()->{
                    if(connectionByeDpi==hop&&sessionGeneration==token&&app.byeDpiMode&&!stopping)stopTunnel("ByeDPI: локальный прокси остановлен");
                }));
            }
            watchIndependentUdp(token);watchRuleHops(token);
            if(connectionByeDpiUdp!=null)connectionByeDpiUdp.requireUnderlyingNetwork(network);
            String udpLabel=(relayUdp&&policy==ByeDpiUdpPolicy.VPN?("Через "+RelaySettings.label(connectionRelay==null?RelaySettings.localMode(this):connectionRelay.settings.mode)):policy.label)+(localUdp?" · "+(udpCount==ByeDpiUdpStrategy.SHARED?ByeDpiUdpStrategy.label(udpCount):independentUdpEvidence):"");
            if(localUdp){
                try{
                    long measured=routedRequest(()->ByeDpiStandalone.verifyRoutedUdp(this,()->stopping),12000L);
                    udpLabel+=" · STUN через TUN "+measured+" мс (маршрут не определён)";
                }catch(Exception notVerified){
                    if(stopping||!core.isRunning()||(hop!=null&&!hop.isHopRunning())||(connectionByeDpiUdp!=null&&!connectionByeDpiUdp.isHopRunning()))throw new IOException("Сеанс остановлен",notVerified);
                    udpLabel+=" · STUN не подтверждён";
                }
            }
            if(stopping||!core.isRunning())throw new IOException("Локальный TUN остановлен");
            ready.set(true);
            final String detail=(noVpn?"noVPN · "+candidate.engine.name()+" · ":"")+request.mode.label+" · TUN установлен · "+(useRelay?"TCP VPN-правил через "+RelaySettings.label(connectionRelay==null?RelaySettings.localMode(this):connectionRelay.settings.mode)+(relayUdp?" · UDP relay разрешён (трафик не проверен)":" · UDP relay блокируется"):"VPN-правила блокируются")+" · UDP: "+udpLabel+
                (ruleHops!=null&&ruleHops.size()>0?" · индивидуальных стратегий "+ruleHops.size():"")+" · маршруты отдельно не проверены";
            app.main.post(()->{
                if(stopping||!app.byeDpiMode||sessionGeneration!=token)return;
                app.active=-1;app.activeEngine=candidate.engine.name();app.activeHostTun=xray;app.awgLatency=-1;
                app.actualConnectionMode=request.mode.label;app.report=detail;
                app.update(State.ACTIVE,detail);
                getSystemService(NotificationManager.class).notify(NOTIFICATION,notification(detail));
                watchAwgNetwork(network);
            });
    }
    /** Independent HEV data plane; no remote VPN candidate. */
    private void startIndependentNoVpn(ByeDpiStandalone.Request request)throws Exception{
        String phase="настройки";
        try{
            if(!HevTunSession.packaged())throw new IOException("noVPN: HEV tun2socks отсутствует в APK");
            SettingsRepository repo=new SettingsRepository(this);
            routing=ConnectionMode.localRouting(this,repo.routing());requestedRouting=routing;
            connection=repo.connection();dns=repo.dns().livePolicy();
            final boolean dpi=request.mode==ConnectionMode.LOCAL_DPI;
            if(routing.blockAds||!routing.effectiveRules().isEmpty()||!routing.activeUdpRules().isEmpty()||routing.hasAppRules())
                throw new IOException("noVPN: локальный HEV пока не поддерживает пользовательские правила маршрутизации / блокировки");
            if(dns.fake||!dns.hosts.isEmpty())throw new IOException("noVPN: FakeDNS и Hosts пока не поддерживаются независимым HEV");
            // Shared transport presets retain VPN-only options for VPN sessions.
            // HEV does not implement these options; they must not prevent noVPN startup.
            DnsSettings.Source source=dpi?dns.byeDpiSource:dns.directSource;
            if(source==DnsSettings.Source.VPN)throw new IOException("noVPN: DNS VPN недоступен, выберите DNS сети");
            phase="физическая сеть";awaitOrdinary();
            final android.net.Network network=coreUnderlyingNetwork();
            if(stopping||!ScanNetwork.matches(request.network,ScanNetwork.current(this)))throw new IOException("Сеть изменилась");
            phase="DNS · "+source.label;
            java.util.List<java.net.InetAddress> resolvers=new java.util.ArrayList<>();
            DnsSettings.Endpoint dnsEndpoint=null;
            if(source==DnsSettings.Source.AUTO||source==DnsSettings.Source.NETWORK){
                resolvers.addAll(DnsManager.ordinaryDns(this,network));
            }else{
                DnsSettings.Endpoint endpoint=source.endpoint(dpi?dns.byeDpi:dns.domestic);
                dnsEndpoint=endpoint;
                resolvers.add(java.net.InetAddress.getByName("198.18.0.2"));
            }
            if(resolvers.isEmpty())throw new IOException("noVPN: DNS текущей сети недоступен");
            int tcp=LocalSocksSplit.DIRECT,udp=LocalSocksSplit.BLOCK;
            String user=null,pass=null;
            ByeDpiUdpPolicy policy=connection.allowUdp?request.udp:ByeDpiUdpPolicy.BLOCK;
            if(policy==ByeDpiUdpPolicy.DIRECT)udp=LocalSocksSplit.DIRECT;
            if(dpi){
                phase="ByeDPI · запуск TCP";
                final int count=ByeDpiUdpStrategy.read(ByeDpiCatalog.prefs(this));
                boolean shared=policy==ByeDpiUdpPolicy.BYEDPI&&count==ByeDpiUdpStrategy.SHARED;
                ByeDpiScanner.Strategy manual=ByeDpiPresets.resolve(
                    ByeDpiPresets.selected(ProfileCatalog.preset(this,ProfileCatalog.Use.BYEDPI)),
                    request.hosts.isEmpty()?"":request.hosts.get(0));
                tcp=manual==null?openVerifiedByeDpiHop(request.strategy,request.hosts,request.network,network,State.STARTING,shared):
                    openManualByeDpiHop(manual,request.hosts,network,State.STARTING,true,shared);
                phase="ByeDPI · запуск UDP";
                if(policy==ByeDpiUdpPolicy.BYEDPI)udp=shared?tcp:openIndependentUdp(count,network,State.STARTING);
            }else if(!"off".equals(RelaySettings.localMode(this))){
                RelaySettings cfg=attachLocalRelay(network);
                java.net.URI ingress=java.net.URI.create(connectionRelay.vpnEntry().raw);
                tcp=ingress.getPort();String[] auth=ingress.getUserInfo().split(":",2);
                user=auth[0];pass=auth[1];
                if(policy==ByeDpiUdpPolicy.VPN){
                    if(cfg.udp)udp=tcp;else policy=ByeDpiUdpPolicy.BLOCK;
                }
            }
            if(policy==ByeDpiUdpPolicy.VPN&&udp==LocalSocksSplit.BLOCK)policy=ByeDpiUdpPolicy.BLOCK;
            if(stopping||cleanupFailed||prepare(this)!=null||!ScanNetwork.matches(request.network,ScanNetwork.current(this)))
                throw new IOException("Подключение отменено или сеть изменилась");
            phase="HEV / SOCKS";independentTun=new HevTunSession();
            independentSocks=new LocalSocksSplit(tcp,udp,this,network,resolvers,connection.ipMode,user,pass,dnsEndpoint,dpi,dns.strategy);
            final HevTunSession hev=independentTun;
            final LocalSocksSplit socks=independentSocks;
            socks.diagnostics(message->app.main.post(()->{if(!stopping&&independentSocks==socks)app.error(message);}));
            String dnsServers=dnsEndpoint==null?resolvers.stream().map(java.net.InetAddress::getHostAddress).collect(java.util.stream.Collectors.joining(", ")):
                dnsEndpoint.type.toUpperCase(java.util.Locale.ROOT)+" "+dnsEndpoint.host+":"+dnsEndpoint.port;
            final String dnsEvidence="noVPN · DNS (конфигурация): "+source.label+" · "+dnsServers+
                " · DNS "+(dpi&&dnsEndpoint!=null&&!"udp".equals(dnsEndpoint.type)?"ByeDPI":"Direct")+" · UDP: "+(policy==ByeDpiUdpPolicy.VPN?"Релей":policy.label)+
                " · UDP разрешён: "+(connection.allowUdp?"да":"нет")+" · IP: "+connection.ipMode+" · DNS IP: "+dns.strategy+" · MTU: "+connection.mtu;
            app.main.post(()->{if(!stopping&&independentSocks==socks)app.error(dnsEvidence);});
            final ByeDpiScanner hop=connectionByeDpi;
            final SubscriptionRelay relay=connectionRelay;
            stage(State.STARTING,request.mode.label+" · независимый TUN");
            Builder builder=new Builder().setSession("igLA · noVPN").setMtu(connection.mtu)
                .setBlocking(false).setUnderlyingNetworks(new android.net.Network[]{network})
                .addAddress("198.18.0.1",30).addRoute("0.0.0.0",0)
                .addAddress("fd83:2::1",126).addRoute("::",0);
            for(java.net.InetAddress ip:resolvers)builder.addDnsServer(ip);
            phase="TUN / HEV";int fd=engineTun(builder,true);
            final long token=++sessionGeneration;
            hev.open(this,fd,connection.mtu,socks.port(),socks.user,socks.pass);
            if(!hev.isRunning())throw new IOException("noVPN: HEV не запущен");
            phase="TUN readiness";routedRequest(()->new TunTraffic(this,()->stopping).awaitVpn(),10000L);
            long ms=-1;String verification="";
            if(dpi&&!request.hosts.isEmpty()){
                phase="DNS / HTTPS через HEV";
                int passed=0;long sum=0;
                List<String> failures=new ArrayList<>();
                long deadline=android.os.SystemClock.elapsedRealtime()+120000L;
                for(String host:request.hosts){
                    if(stopping||!hev.isRunning()||!socks.isRunning())throw new IOException("noVPN: TUN остановлен");
                    long left=deadline-android.os.SystemClock.elapsedRealtime();
                    if(left<=0){failures.add(host+" · общий тайм-аут");continue;}
                    try{
                        ByeDpiStandalone.LocalVerification result=routedRequest(
                            ()->ByeDpiStandalone.verifyLocalRouted(this,Collections.singletonList(host),()->stopping||!hev.isRunning()||Thread.currentThread().isInterrupted()),
                            Math.min(38000L,left));
                        failures.addAll(result.failures);
                        if(result.passed>0){passed++;sum+=result.ms;}
                    }catch(java.net.SocketTimeoutException timeout){failures.add(host+" · тайм-аут проверки");}
                }
                if(!failures.isEmpty()){
                    final String evidence="noVPN · проверка HTTPS "+passed+"/"+request.hosts.size()+"\n"+String.join("\n",failures);
                    app.main.post(()->{if(!stopping&&independentSocks==socks)app.error(evidence);});
                }
                if(passed==0)throw new IOException("HTTPS не подтверждён (0/"+request.hosts.size()+")");
                ms=sum/passed;verification=" · HTTPS "+passed+"/"+request.hosts.size();
            }
            if(stopping||!hev.isRunning()||!socks.isRunning())throw new IOException("noVPN: TUN остановлен");
            if(hop!=null){
                hop.requireUnderlyingNetwork(network);
                hop.watchHopExit(()->app.main.post(()->{
                    if(!stopping&&sessionGeneration==token&&connectionByeDpi==hop)stopTunnel("noVPN: ByeDPI остановлен");
                }));
            }
            if(connectionByeDpiUdp!=null){connectionByeDpiUdp.requireUnderlyingNetwork(network);watchIndependentUdp(token);}
            hev.watch(()->stopping,()->socks.isRunning()&&(hop==null||hop.isHopRunning())&&(relay==null||!relay.closed),()->app.main.post(()->{
                if(!stopping&&sessionGeneration==token&&independentTun==hev)stopTunnel("noVPN: локальный TUN остановлен");
            }));
            final long measured=ms;
            final String detail="noVPN · "+request.mode.label+" · HEV · "+(relay==null?"":"Relay "+RelaySettings.label(relay.settings.mode)+" · ")+"UDP: "+(policy==ByeDpiUdpPolicy.VPN?"Релей":policy.label)+verification;
            app.main.post(()->{
                if(stopping||!app.byeDpiMode||sessionGeneration!=token)return;
                app.active=-1;app.activeEngine="tun2socks";app.activeHostTun=true;app.awgLatency=measured;
                app.actualConnectionMode=request.mode.label;app.report=detail;
                app.update(State.ACTIVE,detail);
                getSystemService(NotificationManager.class).notify(NOTIFICATION,notification(detail));
                watchAwgNetwork(network);
            });
        }catch(Exception|LinkageError failure){
            throw new IOException(phase+" · "+byeDpiError(failure),failure);
        }
    }
    private HevTunSession independentTun;
    private volatile LocalSocksSplit independentSocks;
    /** Whole-device local-only path. No VpnEngine candidate or remote profile. */
    private void startPureByeDpi(ByeDpiStandalone.Request request){
        String phase="подготовка tun2socks";
        try{
            if(!HevTunSession.packaged())throw new IOException("Независимый tun2socks не включён в APK; Xray/sing-box не запускаются");
            SettingsRepository localSettings=new SettingsRepository(this);
            routing=RoutingSettings.defaults();dns=localSettings.dns().livePolicy();connection=localSettings.connectionForPureByeDpi();
            if(dns.enabled&&dns.byeDpiSource!=DnsSettings.Source.AUTO&&dns.byeDpiSource!=DnsSettings.Source.NETWORK)
                throw new IOException("Независимый tun2socks поддерживает только DNS сети / Авто");
            if(!connection.allowUdp||connection.ipMode!=ConnectionSettings.IpMode.DUAL)
                throw new IOException("Чистый ByeDPI требует разрешённого UDP и IPv4/IPv6");
            awaitOrdinary();
            if(stopping||!ScanNetwork.matches(request.network,ScanNetwork.current(this)))throw new IOException("Сеть изменилась");
            android.net.Network network=coreUnderlyingNetwork();
            independentTun=new HevTunSession();
            phase="локальный SOCKS TCP";
            int count=ByeDpiUdpStrategy.read(ByeDpiCatalog.prefs(this));
            boolean shared=count==ByeDpiUdpStrategy.SHARED;
            ByeDpiScanner.Strategy manual=ByeDpiPresets.resolve(
                ByeDpiPresets.selected(ProfileCatalog.preset(this,ProfileCatalog.Use.BYEDPI)),
                request.hosts.isEmpty()?"":request.hosts.get(0));
            int tcp=manual==null?openVerifiedByeDpiHop(request.strategy,request.hosts,request.network,network,State.STARTING,shared)
                :openManualByeDpiHop(manual,request.hosts,network,State.STARTING,true,shared);
            final ByeDpiScanner tcpHop=connectionByeDpi;
            phase="локальный SOCKS UDP";
            int udp=shared?tcp:openIndependentUdp(count,network,State.STARTING);
            final ByeDpiScanner udpHop=shared?tcpHop:connectionByeDpiUdp;
            if(stopping||prepare(this)!=null||!ScanNetwork.matches(request.network,ScanNetwork.current(this)))throw new IOException("Сеть изменилась");
            independentSocks=new LocalSocksSplit(tcp,udp);
            final LocalSocksSplit split=independentSocks;
            final HevTunSession hev=independentTun;
            phase="TUN";
            stage(State.STARTING,"ByeDPI · независимый tun2socks");
            Builder builder=new Builder().setSession("igLA · ByeDPI").setMtu(connection.mtu)
                .setBlocking(false).setUnderlyingNetworks(new android.net.Network[]{network})
                .addAddress("198.18.0.1",30).addRoute("0.0.0.0",0)
                .addAddress("fd83:2::1",126).addRoute("::",0);
            List<java.net.InetAddress> operatorDns=DnsManager.ordinaryDns(this,network);
            if(operatorDns.isEmpty())throw new IOException("ByeDPI: DNS текущей сети недоступен");
            for(java.net.InetAddress address:operatorDns)builder.addDnsServer(address);
            if(stopping)throw new IOException("Отмена");
            tun=TunLease.establish(builder);tunHost=true;
            long token=++sessionGeneration;
            hev.open(this,tun.fd(),connection.mtu,split.port(),split.user,split.pass);
            if(!hev.isRunning())throw new IOException("tun2socks не запущен");
            phase="HTTPS через TUN";
            long measured=routedRequest(()->ByeDpiStandalone.verifyRouted(this,request.hosts,()->stopping||!hev.isRunning()||!split.isRunning()),
                Math.min(90000L,14000L*request.hosts.size()+6000L));
            phase="UDP через TUN";
            String evidence=shared?"Общая стратегия TCP/UDP":independentUdpEvidence;
            try{
                long ms=routedRequest(()->ByeDpiStandalone.verifyRoutedUdp(this,()->stopping||!hev.isRunning()||!split.isRunning()),12000L);
                evidence+=" · STUN/TUN OK ("+ms+" мс)";
            }catch(Exception unavailable){
                if(stopping||!hev.isRunning()||!split.isRunning())throw unavailable;
                evidence+=" · STUN/TUN не подтверждён";
            }
            tcpHop.requireUnderlyingNetwork(network);udpHop.requireUnderlyingNetwork(network);
            if(stopping||!hev.isRunning()||!split.isRunning())throw new IOException("Локальный TUN остановлен");
            final String udpLabel=evidence;
            hev.watch(()->stopping,split::isRunning,()->app.main.post(()->{
                if(!stopping&&sessionGeneration==token&&independentTun==hev)stopTunnel("ByeDPI: tun2socks остановлен");
            }));
            tcpHop.watchHopExit(()->app.main.post(()->{
                if(!stopping&&sessionGeneration==token&&connectionByeDpi==tcpHop)stopTunnel("ByeDPI: TCP SOCKS остановлен");
            }));
            if(!shared)watchIndependentUdp(token);
            app.main.post(()->{
                if(stopping||!app.byeDpiMode||sessionGeneration!=token)return;
                app.active=-1;app.activeEngine="tun2socks";app.activeHostTun=true;app.awgLatency=measured;
                app.actualConnectionMode=ConnectionMode.ONLY.label;app.byeDpiUdpNoticePending=false;
                app.report="ByeDPI · независимый tun2socks\nUDP: "+udpLabel;
                app.update(State.ACTIVE,"ByeDPI · "+measured+" мс · UDP: "+udpLabel);
                getSystemService(NotificationManager.class).notify(NOTIFICATION,notification(app.detail));
                watchAwgNetwork(network);
            });
        }catch(Exception|LinkageError failure){
            final String detail="ByeDPI · "+phase+" · "+byeDpiError(failure);
            if(!stopping)app.main.post(()->stopTunnel(detail));
        }
    }
    private void startStandaloneByeDpi(ByeDpiStandalone.Request request){
        if(request.mode.localRouted()){startLocalRoutes(request);return;}
        if(request.udp==ByeDpiUdpPolicy.BYEDPI){startPureByeDpi(request);return;}
        String phase="ordinary network";
        try{
            // This experimental mode owns the full device TUN, independent of prior profiles.
            routing=RoutingSettings.defaults();dns=new SettingsRepository(this).dns().livePolicy();connection=ConnectionSettings.defaults();
            awaitOrdinary();
            if(!ScanNetwork.matches(request.network,ScanNetwork.current(this)))throw new IOException("ByeDPI: сеть изменилась");
            android.net.Network network=coreUnderlyingNetwork();
            EngineManager.Candidate remote=null;
            StringBuilder udpFailures=new StringBuilder();
            if(request.udp==ByeDpiUdpPolicy.VPN){
                if(!ByeDpiUdpPolicy.supports(request.udpProfile))throw new IOException("ByeDPI: выберите VPN-сервер для UDP");
                EngineManager.ScanSelection candidates=app.engines.connectSelection(request.udpProfile,request.engineMode);
                for(EngineManager.Candidate option:candidates.candidates){
                    if(stopping||cleanupFailed)throw new IOException("cancelled");
                    try{
                        stage(State.STARTING,"ByeDPI · проверка VPN для UDP · "+option.engine.name());
                        probeBeforeTun(option,State.STARTING);
                        remote=option;break;
                    }catch(Exception|LinkageError failure){
                        if(stopping||cleanupFailed)throw new IOException("ByeDPI: проверка VPN прервана");
                        udpFailures.append(option.engine.name()).append(" · ").append(byeDpiError(failure)).append("\n");
                    }
                }
                if(remote==null){
                    final String why="ByeDPI: VPN для UDP недоступен; прямой UDP не разрешён · "+candidates.diagnostic+" "+udpFailures;
                    app.main.post(()->stopTunnel(why));return;
                }
                if(!network.equals(coreUnderlyingNetwork())||!ScanNetwork.matches(request.network,ScanNetwork.current(this)))
                    throw new IOException("ByeDPI: сеть изменилась");
            }
            phase="native / SOCKS / IPC / HTTPS";
            ByeDpiScanner.Strategy manual=ByeDpiPresets.resolve(
                ByeDpiPresets.selected(ProfileCatalog.preset(this,ProfileCatalog.Use.BYEDPI)),
                request.hosts.isEmpty()?"":request.hosts.get(0));
            boolean localUdp=request.udp==ByeDpiUdpPolicy.BYEDPI;
            int port=manual==null?openVerifiedByeDpiHop(request.strategy,request.hosts,request.network,network,State.STARTING,localUdp)
                :openManualByeDpiHop(manual,request.hosts,network,State.STARTING,true,localUdp);
            if(localUdp)stage(State.STARTING,"ByeDPI · UDP ASSOCIATE и protect/bind подтверждены");
            ByeDpiScanner hop=connectionByeDpi;
            if(stopping)throw new IOException("cancelled");
            phase="core configuration";
            Profile local=Profile.parse("socks://127.0.0.1:"+port+"#ByeDPI");
            String selectedEngine=remote!=null?remote.engine.name():
                EngineManager.AUTO.equals(request.engineMode)?
                    (app.engines.available(EngineManager.SING)?EngineManager.SING:EngineManager.XRAY):request.engineMode;
            EngineManager.ScanSelection choices=app.engines.connectSelection(local,selectedEngine);
            if(choices.candidates.size()!=1)throw new IOException("ByeDPI: ядро недоступно");
            EngineManager.Candidate candidate=choices.candidates.get(0);
            boolean xray=candidate.engine.usesHostTun();
            String config=ByeDpiStandalone.compile(candidate.config,remote==null?null:remote.config,xray,request.udp);
            config=DnsManager.compileLocal(config,xray,routing,dns,null,DnsManager.ordinaryEndpoint(this,network),
                RoutingSettings.Action.BYEDPI,"proxy");
            String udpResult=request.udp.label+(remote==null?"":" · "+remote.engine.name()+" (UDP не проверен)");
            activeAdapter=candidate.engine;
            long token=++sessionGeneration;
            core=candidate.engine.open(this,()->app.main.post(()->{
                if(sessionGeneration==token&&!stopping&&app.byeDpiMode)stopTunnel("ByeDPI: TUN остановлен");
            }),code->{});
            if(stopping)throw new IOException("cancelled");
            if(stopping||cleanupFailed||prepare(this)!=null)throw new IOException("cancelled");
            phase="core start / TUN";
            DnsDiagnostics.Snapshot dnsSnapshot=DnsDiagnostics.capture(config,xray,dns);
            app.lastDnsAttempt=dnsSnapshot;
            core.start(config,xray?hostTun():-1);
            if(!core.isRunning()||tun==null)throw new IOException("ByeDPI: TUN не установлен");
            app.liveDnsSnapshot=dnsSnapshot;
            phase="HTTPS through TUN";
            stage(State.STARTING,"ByeDPI · проверка HTTPS через TUN");
            long measured=routedRequest(()->ByeDpiStandalone.verifyRouted(this,request.hosts,()->stopping),
                    Math.min(90000L,14000L*request.hosts.size()+6000L));
            if(stopping||!core.isRunning())throw new IOException("cancelled");
            if(localUdp){
                phase="UDP through TUN";
                stage(State.STARTING,"ByeDPI · проверка UDP (STUN) через TUN");
                try{
                    long udpMs=routedRequest(()->ByeDpiStandalone.verifyRoutedUdp(this,()->stopping||Thread.currentThread().isInterrupted()),12000L);
                    udpResult+=" · STUN через TUN OK ("+udpMs+" мс)";
                }catch(Exception unavailable){
                    // Keep working TCP; do not call UDP verified or fall back to a direct outbound.
                    if(stopping||!core.isRunning()||!hop.isHopRunning())throw new IOException("cancelled");
                    udpResult+=" · UDP ASSOCIATE OK · STUN через TUN не подтверждён";
                    android.util.Log.w("IglaByeDPI","UDP STUN not verified",unavailable);
                }
            }
            if(stopping||!core.isRunning()||!hop.isHopRunning())throw new IOException("cancelled");
            hop.requireUnderlyingNetwork(network);
            final String udpLabel=udpResult;
            hop.watchHopExit(()->app.main.post(()->{
                if(connectionByeDpi==hop&&app.byeDpiMode&&!stopping)stopTunnel("ByeDPI: локальный прокси остановлен");
            }));
            app.main.post(()->{
                if(stopping||!app.byeDpiMode)return;
                app.active=request.udp==ByeDpiUdpPolicy.VPN?app.profiles.indexOf(request.udpProfile):-1;
                app.activeEngine=candidate.engine.name();app.activeHostTun=xray;app.awgLatency=measured;
                app.actualConnectionMode=ConnectionMode.ONLY.label;
                app.byeDpiUdpNoticePending=request.udp==ByeDpiUdpPolicy.VPN;
                app.report="ByeDPI · TCP\nUDP: "+udpLabel;
                app.update(State.ACTIVE,"ByeDPI · "+measured+" мс · UDP: "+udpLabel);
                getSystemService(NotificationManager.class).notify(NOTIFICATION,notification(app.detail));
                watchAwgNetwork(network);
            });
        }catch(Exception|LinkageError failure){
            final String detail="ByeDPI · "+phase+" · "+byeDpiError(failure);
            android.util.Log.e("IglaByeDPI",detail,failure);
            if(!stopping)app.main.post(()->stopTunnel(detail));
        }
    }

    private android.net.Network openAmnezia(AwgProfile profile) throws Exception {
        if(!AwgSession.available(this)||!BuildConfig.SINGLE_APK_TUN)throw new IOException("AWG native unavailable");
        if(systemAlwaysOn()||systemLockdown())throw new IOException("AWG Always-on unavailable");
            if(stopping)throw new IOException("cancelled");
            awaitOrdinary();
            android.net.Network network=coreUnderlyingNetwork();
            java.net.InetAddress[] found=network.getAllByName(profile.host);
            if(found.length==0)throw new IOException("AWG DNS");
            java.net.InetAddress endpoint=found[0];
            if(stopping||!network.equals(coreUnderlyingNetwork()))throw new IOException("AWG network changed");
            Builder builder=new Builder().setSession("igLA · AmneziaWG").setMtu(profile.mtu)
                .setBlocking(true).setUnderlyingNetworks(new android.net.Network[]{network});
            for(AwgProfile.Address address:profile.addresses)builder.addAddress(address.ip,address.prefix);
            for(java.net.InetAddress dnsAddress:profile.dns)builder.addDnsServer(dnsAddress);
            if(profile.ipv4)builder.addRoute("0.0.0.0",0);
            if(profile.ipv6)builder.addRoute("::",0);
            // Do not allow an absent address family to escape the full tunnel.
            if(stopping||prepare(this)!=null)throw new IOException("cancelled");
            tun=TunLease.establish(builder);tunHost=true;
            awgSession=new AwgSession();awgSession.start(this,tun.fd(),profile,network,endpoint);
        return network;
    }
    private void startAmnezia(AwgProfile profile,int index,boolean checkOnly){
        String phase="запуск нативного ядра";
        try{
            // The native AWG session owns its DNS and routes. Never silently
            // bypass a user-configured routing policy or chained proxy.
            SettingsRepository settings=new SettingsRepository(this);
            ConnectionSettings transport=settings.connection();
            DnsSettings awgDns=settings.dns();
            boolean customDns=awgDns.enabled&&(awgDns.vpnCustom||awgDns.split||awgDns.fake||!awgDns.hosts.isEmpty());
            if(!checkOnly&&(settings.routing().custom()||customDns||settings.chain().enabled
                    ||transport.ipMode!=ConnectionSettings.IpMode.DUAL||!transport.allowUdp)){
                app.main.post(()->stopTunnel("AmneziaWG: отключите пользовательскую маршрутизацию, DNS, цепочку прокси и ограничения IP/UDP"));return;
            }
            if(systemAlwaysOn()||systemLockdown()){
                app.main.post(()->stopTunnel("AmneziaWG: Always-on и Lockdown пока не поддерживаются"));return;
            }
            routing=RoutingSettings.defaults();requestedRouting=routing;dns=DnsSettings.defaults();
            android.net.Network network=openAmnezia(profile);
            phase="HTTPS через TUN";
            stage(State.STARTING,"AmneziaWG · проверка HTTPS через TUN");
            Checks.Result result=routedRequest(()->new TunTraffic(this,()->stopping||Thread.currentThread().isInterrupted()).verify(),SCAN_PING_BUDGET_MS);
            if(stopping)return;
            if(result.ms<0){
                app.main.post(()->{if(obsoleteConnectionResult())return;if(index>=0){app.recordHttps(index,result.ms);if(index<app.profiles.size())app.recordConnectionError(app.profiles.get(index),"Связь не подтверждена");}stopTunnel("AmneziaWG · HTTPS не подтверждён · "+result.errors);});return;
            }
            phase="рукопожатие";
            if(!awgSession.handshake())throw new IOException("AWG handshake not verified");
            app.main.post(()->{
                if(obsoleteConnectionResult())return;
                if(index>=0){app.recordHttps(index,result.ms);if(index<app.profiles.size())app.recordConnectionError(app.profiles.get(index),"");}
                if(checkOnly){stopTunnel(null,"AmneziaWG · сервер доступен · "+result.ms+" мс");return;}
                app.awgMode=true;app.active=index;app.activeEngine="AmneziaWG";app.activeHostTun=true;app.awgLatency=result.ms;
                app.actualConnectionMode=ConnectionMode.VPN.label;
                app.report="";app.update(State.ACTIVE,"AmneziaWG · "+result.ms+" мс"+(wantsByeDpiHop()?" · только vpn":""));
                getSystemService(NotificationManager.class).notify(NOTIFICATION,notification(app.detail));
                watchAwgNetwork(network);
                if(index>=0&&settings.autoMeasureSpeed())beginSpeed(false);
            });
        }catch(Exception|LinkageError failure){
            String detail="AmneziaWG · "+phase+" · "+safeReason(failure);
            if(!stopping)app.main.post(()->stopTunnel(detail));
        }
    }

    private ScanPolicy.Result scanAmnezia(Profile profile,double minimum,long maxPing,ScanPayload payload,ScanTimeouts limits) throws Exception {
        long ms=-1;
        String phase="запуск ядра";
        try {
            scanStage("AmneziaWG · TUN");
            openAmnezia(profile.awg());
            phase="HTTPS";
            TunTraffic traffic=new TunTraffic(this,()->stopping||Thread.currentThread().isInterrupted());
            Checks.Result checked=routedRequest(traffic::verify,limits.https*1000L);
            if(checked.ms<0)return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"AmneziaWG · HTTPS · "+checked.errors);
            phase="рукопожатие";
            if(!awgSession.handshake())return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"AmneziaWG · рукопожатие не подтверждено");
            ms=checked.ms;
            ScanPolicy.Result rejected=ScanPolicy.ping(ms,maxPing);
            if(rejected!=null)return rejected;
            phase="скорость";
            scanStage("AmneziaWG · "+ms+" мс · скорость через TUN");
            double speed=routedRequest(()->traffic.downloadBatch(TunTraffic.AUTO_BYTES,payload,limits.speedAttemptMs()),scanTunSpeedBudget(limits));
            return ScanPolicy.speed(ms,speed,minimum,"AmneziaWG · TUN");
        }catch(Exception|LinkageError failure){
            // Infrastructure/handshake errors are inconclusive; never prune them.
            if(ms>=0&&"скорость".equals(phase))return ScanPolicy.speed(ms,-1,minimum,"AmneziaWG · TUN");
            return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,ms,-1,"AmneziaWG · "+phase+" · "+safeReason(failure));
        }finally{closeScanSession();}
    }
    private void watchAwgNetwork(android.net.Network expected){
        android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
        android.net.ConnectivityManager.NetworkCallback callback=new android.net.ConnectivityManager.NetworkCallback(){
            @Override public void onLost(android.net.Network n){
                if(expected.equals(n))app.main.post(()->{
                    if(awgNetworkCallback==this&&app.specialVpn()&&!stopping)stopTunnel(app.specialVpnLabel()+": исходная сеть потеряна");
                });
            }
        };
        awgNetworkCallback=callback;
        try{
            cm.registerNetworkCallback(new android.net.NetworkRequest.Builder()
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(),callback);
            if(cm.getNetworkCapabilities(expected)==null)stopTunnel(app.specialVpnLabel()+": исходная сеть потеряна");
        }catch(RuntimeException failure){awgNetworkCallback=null;stopTunnel(app.specialVpnLabel()+": наблюдение за сетью недоступно");}
    }
    private void cancelAwgWatch(){
        android.net.ConnectivityManager.NetworkCallback callback=awgNetworkCallback;awgNetworkCallback=null;
        if(callback!=null)try{getSystemService(android.net.ConnectivityManager.class).unregisterNetworkCallback(callback);}catch(RuntimeException ignored){}
    }

    private void disposeCore() throws Exception {
        app.liveDnsSnapshot=null;
        // Stop the native packet loop while its SOCKS endpoint and TUN FD
        // are still valid. Then cancel and drain all old local sessions.
        try{
            try{
                if(independentTun!=null){independentTun.close();independentTun=null;}
            }finally{
                LocalSocksSplit split=independentSocks;
                if(split!=null){split.close();split.awaitStopped();independentSocks=null;}
            }
        }catch(Exception|LinkageError failure){
            cleanupFailed=true;
            android.util.Log.e("IglaConnect","HEV shutdown failed",failure);
            throw new IOException("tun2socks cleanup failed",failure);
        }
        if(awgSession!=null){
            AwgSession old=awgSession;awgSession=null;
            try{old.close();}catch(RuntimeException|LinkageError failure){cleanupFailed=true;throw new IOException("AWG cleanup failed",failure);}
        }
        app.subscriptionUpstream=null;invalidateAttached();stopSharing();shareUpstream=null;
        sessionGeneration++;
        XrayScanProxy proxy=activeSpeedProxy;
        activeSpeedProxy=null;
        if(proxy!=null) proxy.close();
        if(core!=null) {
            try { core.dispose(); core=null; }
            catch(Exception | LinkageError e) { cleanupFailed=true; throw new IOException("engine cleanup failed",e); }
        }
        CallLogDiagnostics.stopped();
    }
    private void closeTun() throws IOException {
        if(tun!=null) { TunLease old=tun; tun=null; old.close(); }
    }
    private void closeScanSession() throws Exception {
        try { disposeCore(); } finally { closeTun(); }
    }

    // Do not remove a profile when the local VPN infrastructure failed.
    private boolean completedNetworkProbe(Checks.Result result,String socketDiagnostic) {
        if(!result.valid || stopping || ScanPolicy.tunDnsFailure(result.errors)) return false;
        return !Checks.localNetworkFailure(result.errors+"\n"+socketDiagnostic);
    }

    private ScanPolicy.Result localProbeFailure(Checks.Result result,String diagnostic) {
        String details=result.errors+"\n"+diagnostic;
        if(result.ms<0 && Checks.localNetworkFailure(details))
            return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,ScanPolicy.LOCAL_NETWORK_ERROR+" · "+details);
        return null;
    }

    private void scanStage(String detail) {
        stage(State.SCANNING,scanProgress+" · "+detail);
    }

    private void loadSearchSettings(){
        SettingsRepository repo=new SettingsRepository(this,SettingsRepository.Scope.SCAN);
        searchSession=true;
        searchTransportId=repo.transportId();
        scanUseVpnDns=repo.scanUseVpnDns();
        scanUseVpnTransport=repo.scanUseVpnTransport();
        scanByeDpi=repo.scanByeDpi();
        scanTransportFields=new ProfileCatalog(this).transportFields(searchTransportId);
        searchByeDpiPreset=ByeDpiCatalog.prefs(this).getString(ProfileCatalog.presetKey(searchTransportId),"");
        if(scanByeDpi&&!ByeDpiScanner.available(this))throw new IllegalStateException("ByeDPI отсутствует в сборке");
        // Split DNS follows actual routing; search is always global VPN.
        dns=scanUseVpnDns?repo.dns().livePolicy().withSplit(false):DnsSettings.defaults();
        connection=scanUseVpnTransport?repo.connection():ConnectionSettings.defaults();
        // When DNS inheritance is off, keep the standard resolver, but respect
        // the transport's selected IP family (the core requires matching DNS).
        if(!scanUseVpnDns&&connection.ipMode!=ConnectionSettings.IpMode.DUAL)
            dns=new DnsSettings(true,false,false,DnsSettings.DEFAULT_VPN_DNS,"https://1.0.0.1/dns-query",
                connection.ipMode==ConnectionSettings.IpMode.IPV4?DnsSettings.Strategy.IPV4:DnsSettings.Strategy.IPV6,"");
        chain=scanUseVpnTransport?repo.chain():ChainSettings.defaults();
        chainEntries=chain.entries(app.profiles);
        scanRelayMode=scanUseVpnTransport?RelaySettings.vpnMode(this,false,repo.transportId()):"off";
    }
    private boolean searchAwgUnsupported(){
        return scanUseVpnDns||scanUseVpnTransport&&(chain.enabled||!"off".equals(scanRelayMode)
            ||connection.optionalMask()!=0||connection.echMode!=EchOptions.Mode.PROFILE
            ||connection.ipMode!=ConnectionSettings.IpMode.DUAL||searchTransportNeedsTun());
    }
    private boolean searchTransportNeedsTun(){
        return scanUseVpnTransport&&connection.requiresScanTun();
    }
    // DNS, Hosts and the IP-family preference can be enforced by both local
    // proxy cores. FakeDNS and TUN-specific network policy need the interface.
    private boolean searchNeedsTun(){return dns.fake||searchTransportNeedsTun();}
    private String compileSearchProxy(XrayScanProxy proxy,String config,boolean xray)throws Exception{
        String standalone=proxy.configureStandalone(config,xray);
        if(!dns.enabled)return standalone;
        return DnsManager.compileScanProxy(standalone,xray,dns,
            dns.vpnSource==DnsSettings.Source.NETWORK?DnsManager.ordinaryEndpoint(this,coreUnderlyingNetwork()):null);
    }
    private String compileSelectedChain(EngineManager.Candidate candidate,Profile exit,String config,State state,boolean forSearch)throws Exception{
        if(chainEntries.isEmpty())throw new XrayConfig.InvalidProfile("Сервер цепочки отсутствует");
        ChainSettings.validateOrder(chainEntries);
        boolean relayFirst=ChainSettings.relayFirst(chainEntries);
        if(relayFirst&&!forSearch&&((!ConnectionMode.whitelistEnabled(this)&&!ConnectionMode.globalRouting(this))||wantsByeDpiHop()))
            throw new XrayConfig.InvalidProfile("Relay в цепочке требует глобальной маршрутизации или режима белых списков, без ByeDPI");
        List<String> configs=new ArrayList<>();
        String exitId=ProfileList.identity(exit);
        int first=relayFirst?1:0;
        for(int i=first;i<chainEntries.size();i++){
            Profile node=chainEntries.get(i);
            if(exitId.equals(ProfileList.identity(node)))throw new XrayConfig.InvalidProfile("Выходной сервер уже входит в цепочку");
            configs.add(app.engines.compileVerified(candidate.engine,node,true));
        }
        boolean xray=candidate.engine.usesHostTun();
        if(!relayFirst)return ChainSettings.compileChain(config,configs,xray);
        Profile relayNode=chainEntries.get(0);
        RelaySettings cfg=RelayNode.chainSettings(relayNode);
        Profile target=first<chainEntries.size()?chainEntries.get(first):exit;
        String targetConfig=configs.isEmpty()?config:configs.get(0);
        try{
            String entry=openTcpRelayEntry(candidate,target,targetConfig,state,cfg,configs.isEmpty());
            configs.add(0,entry);
            String result=configs.size()==1?ChainSettings.compileByeDpi(config,entry,xray):ChainSettings.compileChain(config,configs,xray);
            effectiveTransportSummary+=" · "+RelaySettings.label(cfg.mode)+" (цепочка)";
            return result;
        }catch(Exception|LinkageError failure){closeRelayHop();throw failure;}
    }
    private void validateSearchCandidate(EngineManager.Candidate candidate)throws XrayConfig.InvalidProfile{
        if(!BuildConfig.SINGLE_APK_TUN&&(scanUseVpnDns||scanUseVpnTransport))
            throw new XrayConfig.InvalidProfile("Настройки поиска требуют встроенного TUN");
        if(!dns.supports(candidate.engine.usesHostTun()))
            throw new XrayConfig.InvalidProfile("DNS: ядро не поддерживает выбранный DoT/FakeDNS");
        try{connection.validateDns(dns);}
        catch(IllegalArgumentException invalid){throw new XrayConfig.InvalidProfile(invalid.getMessage());}
        if(chain.enabled&&chainEntries.isEmpty())throw new XrayConfig.InvalidProfile("Сервер цепочки отсутствует");
    }
    private String compileSearchTun(String config,boolean xray,boolean combined)throws Exception{
        config=DnsManager.compileLive(config,xray,RoutingSettings.defaults(),dns,null,combined,false,
            dns.vpnSource==DnsSettings.Source.NETWORK?DnsManager.ordinaryEndpoint(this,coreUnderlyingNetwork()):null,false);
        if(combined)config=ByeDpiUdpPolicy.readVpn(ByeDpiCatalog.prefs(this)).applyCombined(config,xray);
        return ConnectionSettings.compile(config,xray,connection);
    }
    private ScanPolicy.Result configuredScan(EngineManager.Candidate candidate,Profile profile,boolean combined,
            double minimum,long maxPing,boolean throughTun,ScanPayload payload,ScanTimeouts limits)throws Exception{
        try{
            validateSearchCandidate(candidate);
            String config=candidate.config;
            if(scanUseVpnTransport){
                // Strict: a successful check must use the requested options.
                config=ConnectionSettings.compileOutbound(config,candidate.engine.usesHostTun(),connection);
                if(chain.enabled&&combined)throw new XrayConfig.InvalidProfile("Цепочка прокси несовместима с ByeDPI");
                if(chain.enabled){
                    if(!"off".equals(scanRelayMode))throw new XrayConfig.InvalidProfile("Выключите отдельный relay: вход задан цепочкой");
                    config=compileSelectedChain(candidate,profile,config,State.SCANNING,true);
                }
            }
            if(!"off".equals(scanRelayMode)){
                if(combined||chain.enabled)throw new XrayConfig.InvalidProfile("Relay несовместим с ByeDPI или цепочкой прокси");
                RelaySelection relay=attachRelayHop(candidate,profile,config,State.SCANNING,true);
                config=relay.config;
            }
            EngineManager.Candidate prepared=new EngineManager.Candidate(candidate.engine,config);
            ScanPolicy.Result result=combined?scanCombined(prepared,profile,minimum,maxPing,throughTun||searchNeedsTun(),payload,limits)
                :scanByMode(prepared,minimum,maxPing,throughTun,payload,limits);
            // A failed test with shared settings cannot establish that the
            // individual profile is bad. Retain it for a baseline recheck.
            if((scanUseVpnDns||scanUseVpnTransport)&&result.ms<0&&result.unsuitable())
                return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,ScanPolicy.LOCAL_NETWORK_ERROR+
                    " · Не подтверждена проверка с настройками VPN · "+result.note,false,result.downloadedBytes);
            return result;
        }catch(XrayConfig.InvalidProfile|IllegalArgumentException|org.json.JSONException invalid){
            return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,ScanPolicy.LOCAL_NETWORK_ERROR+
                " · Настройки поиска: "+invalid.getMessage(),false);
        }catch(Exception failure){
            if("off".equals(scanRelayMode)&&!ChainSettings.relayFirst(chainEntries))throw failure;
            return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,ScanPolicy.LOCAL_NETWORK_ERROR+
                " · Relay: "+safeReason(failure),false);
        }finally{closeRelayHop();}
    }

    private ScanPolicy.Result scanAttempt(EngineManager.Candidate candidate, double minimum,long maxPing,ScanPayload payload,ScanTimeouts limits,long proxyMs) throws Exception {
        String config=candidate.config;
        boolean xray = candidate.engine.usesHostTun();
        final boolean combined=connectionByeDpi!=null;
        if(xray&&!BuildConfig.SINGLE_APK_TUN)
            return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,ScanPolicy.LOCAL_NETWORK_ERROR+
                " · Xray: проверка через TUN требует одноапковой сборки со встроенным TUN; выберите проверку через прокси",false);
        long ms = -1;
        PreflightDiagnostics diagnostics=scanCaptureHy2?new PreflightDiagnostics():null;
        try {
            if(combined||dns.enabled||searchNeedsTun()){
                try{config=compileSearchTun(config,xray,combined);}
                catch(Exception failure){return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,ScanPolicy.TUN_DNS_ERROR+" · "+safeReason(failure),false);}
            }
            String sessionConfig = diagnostics==null?config:diagnostics.configure(this,config,xray);
            core = candidate.engine.open(this, () -> {}, code -> {});
            int fd=xray ? hostTun(combined) : -1;
            if (stopping) return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN, -1, -1, "Отмена");
            long coreStarted=android.os.SystemClock.elapsedRealtime();
            core.start(sessionConfig, fd);
            long coreMs=android.os.SystemClock.elapsedRealtime()-coreStarted;
            if (!core.isRunning()) throw new IllegalStateException("core not running");
            TunTraffic traffic = new TunTraffic(this, () -> stopping||Thread.currentThread().isInterrupted());
            // Measure the actual routed connection whenever our UID is in the VPN.
            // The native proxy probe is not a prerequisite for a working TUN.
            long httpsLimit=limits.https*1000L;
            long httpsDeadline=ScanTimeouts.deadline(httpsLimit);
            long probeStarted=android.os.SystemClock.elapsedRealtime();
            Checks.Result checked;
            try{
                checked=routedRequest(traffic::verify,httpsLimit);
            }finally{
                if(connectionByeDpi!=null)scanProbeTiming+="Ядро: "+coreMs+" мс · HTTPS целиком: "
                    +(android.os.SystemClock.elapsedRealtime()-probeStarted)+" мс\n"
                    +traffic.probeTrace();
            }
            if((combined||dns.enabled)&&ScanPolicy.tunDnsFailure(checked.errors))return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,ScanPolicy.TUN_DNS_ERROR+" · "+checked.errors);
            ScanPolicy.Result localFailure=localProbeFailure(checked,core.connectionDiagnostic());
            if(localFailure!=null)return localFailure;
            if(ScanPolicy.timedOut(checked)||(checked.ms<0&&ScanTimeouts.expired(httpsDeadline)))return new ScanPolicy.Result(ScanPolicy.Verdict.TIMEOUT,-1,-1,"Тайм-аут · HTTPS",completedNetworkProbe(checked,core.connectionDiagnostic()));
            ScanPolicy.Result rejected=ScanPolicy.ping(checked.ms<0?-1:proxyMs<0?checked.ms:proxyMs,maxPing);
            if(checked.ms<0 && !checked.errors.isEmpty())
                rejected=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,checked.errors,completedNetworkProbe(checked,core.connectionDiagnostic()));
            if(rejected!=null) {
                android.util.Log.i("IglaScan","engine="+candidate.engine.name()+" ping_ms="+checked.ms+" max_ms="+maxPing+" skip_speed=true verdict="+rejected.verdict);
                return rejected;
            }
            ms = proxyMs<0?checked.ms:proxyMs;
            android.util.Log.i("IglaScan","engine="+candidate.engine.name()+" ping_ms="+ms+" max_ms="+maxPing+" skip_speed=false");
            scanStage("Задержка "+ms+" мс · измерение скорости через TUN");
            try {
                double speed=routedRequest(()->traffic.downloadBatch(TunTraffic.AUTO_BYTES,payload,limits.speedAttemptMs()),scanTunSpeedBudget(limits));
                return ScanPolicy.speed(ms, speed, minimum, candidate.engine.name() + " · TUN");
            } catch (Exception e) {
                // A blocked/failed measurement server is not proof of a dead or slow VPN.
                android.util.Log.i("IglaScan","TUN speed unavailable · "+safeReason(e));
                return ScanPolicy.speed(ms,-1,minimum,candidate.engine.name()+" · TUN");
            }
        } catch (LinkageError | SecurityException fatal) {
            throw new IOException("scan infrastructure failed", fatal);
        } catch (Exception e) {
            // Startup errors may be device/local rather than profile-specific.
            String failure=Checks.reason(e);
            if(Checks.localNetworkFailure(failure))return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,ms,-1,ScanPolicy.LOCAL_NETWORK_ERROR+" · "+failure);
            if(ScanPolicy.timedOut(e))return ScanPolicy.timeout(ms,"HTTPS");
            return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN, ms, -1, failure);
        } finally {
            try{closeScanSession();}finally{finishHy2ScanCapture(diagnostics);}
        }
    }

    private void finishHy2ScanCapture(PreflightDiagnostics diagnostics){
        if(diagnostics!=null)try{scanCertRejected|=diagnostics.hy2CertificateRejected();}finally{diagnostics.close();}
    }

    private ScanPolicy.Result proxyScanAttempt(EngineManager.Candidate candidate,double minimum,long maxPing,ScanPayload payload,ScanTimeouts limits,boolean pingOnly) throws Exception {
        XrayScanProxy proxy=null;
        long ms=-1;
        PreflightDiagnostics diagnostics=scanCaptureHy2?new PreflightDiagnostics():null;
        try {
            awaitOrdinary();
            proxy=new XrayScanProxy(this);
            activeScanProxy=proxy;
            String config=compileSearchProxy(proxy,candidate.config,candidate.engine.usesHostTun());
            core=candidate.engine.open(this,()->{},code->{});
            long coreStarted=android.os.SystemClock.elapsedRealtime();
            core.startProxyScan(diagnostics==null?config:diagnostics.configure(this,config,candidate.engine.usesHostTun()));
            long coreMs=android.os.SystemClock.elapsedRealtime()-coreStarted;
            if(!core.isRunning() || tun!=null) throw new IOException("unexpected proxy scan state");
            ensureOrdinaryNetwork();
            android.util.Log.i("IglaScan","mode=proxy system_vpn=false vpn_dns="+dns.enabled+" dns_strategy="+dns.strategy);
            scanStage("HTTPS через локальный прокси"+(dns.enabled?" · DNS VPN":""));
            long probeStarted=android.os.SystemClock.elapsedRealtime();
            Checks.Result ping;
            try{ping=proxy.quickVerify(()->stopping,limits.https*1000L);}
            finally{
                if(connectionByeDpi!=null)scanProbeTiming+="Ядро: "+coreMs+" мс · HTTPS целиком: "
                    +(android.os.SystemClock.elapsedRealtime()-probeStarted)+" мс\n"+proxy.preflightTrace();
            }
            if(stopping) return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"Отмена");
            ms=ping.ms;
            ScanPolicy.Result localFailure=localProbeFailure(ping,core.connectionDiagnostic());
            if(localFailure!=null)return localFailure;
            if(ScanPolicy.timedOut(ping))return new ScanPolicy.Result(ScanPolicy.Verdict.TIMEOUT,-1,-1,"Тайм-аут · HTTPS",completedNetworkProbe(ping,core.connectionDiagnostic()));
            ScanPolicy.Result rejected=ScanPolicy.ping(ms,maxPing);
            if(ms<0 && !ping.errors.isEmpty()) {
                ensureOrdinaryNetwork();
                String diagnostic=core.connectionDiagnostic();
                rejected=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,ping.errors+"\n"+diagnostic,
                        completedNetworkProbe(ping,diagnostic));
            }
            android.util.Log.i("IglaScan","mode=proxy engine="+candidate.engine.name()+" ping_ms="+ms+" max_ms="+maxPing+" skip_speed="+(rejected!=null));
            if(rejected!=null) return rejected;
            if(pingOnly)return new ScanPolicy.Result(ScanPolicy.Verdict.GOOD,ms,-1,"HTTPS");
            scanStage("Задержка "+ms+" мс · скорость через локальный прокси");
            try {
                double speed=proxy.downloadBatch(TunTraffic.AUTO_BYTES,()->stopping,payload,limits.speedAttemptMs());
                ensureOrdinaryNetwork();
                android.util.Log.i("IglaScan","mode=proxy speed="+speed);
                return ScanPolicy.speed(ms,speed,minimum,candidate.engine.name()+" · прокси");
            } catch(Exception e) {
                android.util.Log.i("IglaScan","proxy speed unavailable · "+Checks.reason(e)+" · "+proxy.speedDiagnostic());
                return ScanPolicy.speed(ms,-1,minimum,candidate.engine.name()+" · прокси");
            }
        } catch(LinkageError | SecurityException fatal) {
            throw new IOException("scan infrastructure failed",fatal);
        } catch(Exception e) {
            String failure=Checks.reason(e);
            if(Checks.localNetworkFailure(failure))return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,ms,-1,ScanPolicy.LOCAL_NETWORK_ERROR+" · "+failure);
            if(ScanPolicy.timedOut(e))return ScanPolicy.timeout(ms,"HTTPS");
            return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,ms,-1,failure);
        } finally {
            activeScanProxy=null;
            if(proxy!=null) proxy.close();
            try{closeScanSession();}finally{finishHy2ScanCapture(diagnostics);}
        }
    }

    private ScanPolicy.Result scanByMode(EngineManager.Candidate candidate,double minimum,long maxPing,boolean throughTun,ScanPayload payload,ScanTimeouts limits) throws Exception {
        if(!throughTun&&!searchNeedsTun())return proxyScanAttempt(candidate,minimum,maxPing,payload,limits,false);
        if(!BuildConfig.SINGLE_APK_TUN)return scanAttempt(candidate,minimum,maxPing,payload,limits,-1);
        long proxyMs=-1;
        if(!dns.enabled&&!searchNeedsTun()){
            ScanPolicy.Result ping=proxyScanAttempt(candidate,minimum,maxPing,payload,limits,true);
            if(ping.verdict!=ScanPolicy.Verdict.GOOD||stopping||cleanupFailed)return ping;
            proxyMs=ping.ms;
        }
        ScanPolicy.Result first=scanAttempt(candidate,minimum,maxPing,payload,limits,proxyMs);
        if(stopping||cleanupFailed||!ScanPolicy.needsTunConfirmation(first))return first;
        // All HTTPS targets can fail during Android network/core transition.
        // A fresh session (never a direct request) must independently confirm
        // a negative result before a TUN scan is allowed to prune the profile.
        android.util.Log.w("IglaScan","TUN_NEGATIVE_RECHECK engine="+candidate.engine.name());
        awaitOrdinary();
        Thread.sleep(600);
        if(stopping)return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"Отмена");
        ScanPolicy.Result second=scanAttempt(candidate,minimum,maxPing,payload,limits,proxyMs);
        ScanPolicy.Result confirmed=ScanPolicy.confirmTunFailure(first,second);
        android.util.Log.i("IglaScan","TUN_NEGATIVE_RECHECK_RESULT engine="+candidate.engine.name()+
            " verdict="+confirmed.verdict+" ping_ms="+confirmed.ms+" prune="+confirmed.unsuitable());
        return confirmed;
    }

    private ScanPolicy.Result scanCombined(EngineManager.Candidate candidate,Profile profile,double minimum,long maxPing,boolean throughTun,ScanPayload payload,ScanTimeouts limits) throws Exception {
        if(!BuildConfig.SINGLE_APK_TUN||!ByeDpiScanner.available(this))
            return new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"ByeDPI: ядро недоступно");
        long started=android.os.SystemClock.elapsedRealtime();
        long setupMs=-1;
        scanHopReused=false;
        scanProbeTiming="";
        ScanPolicy.Result result=null;
        String strategy="не запущена",endpointEvidence="";boolean incomplete=false;
        try{
            scanStage("VPN + ByeDPI · "+candidate.engine.name());
            String fingerprint=ScanNetwork.current(this);
            List<ByeDpiScanner.Strategy> pool=countryByeDpiCandidates(State.SCANNING,fingerprint);
            if(pool==null)pool=Collections.singletonList(null);
            if(pool.isEmpty()){
                result=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"ByeDPI: сначала найдите рабочие стратегии страны маршрутизации");
                return result;
            }
            for(ByeDpiScanner.Strategy option:pool){
                if(stopping||cleanupFailed||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this))){incomplete=true;break;}
                String compiled;
                try{
                    compiled=attachByeDpiHop(candidate,profile,candidate.config,State.SCANNING,option);
                    setupMs=android.os.SystemClock.elapsedRealtime()-started;
                    EngineManager.Candidate chained=new EngineManager.Candidate(candidate.engine,compiled);
                    result=scanByMode(chained,minimum,maxPing,throughTun,payload,limits).safeCombined();
                    if(result.ms>=0)return result;
                    incomplete|=!result.unsuitable();
                }catch(Exception|LinkageError failure){
                    incomplete=true;result=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"ByeDPI · "+byeDpiError(failure));
                }
                if(option!=null&&!stopping){
                    final String detail=option.name+" · "+candidate.engine.name()+" · VPN + ByeDPI не подтверждён";
                    app.main.post(()->app.error(detail));
                }
                ByeDpiScanner activeHop=connectionByeDpi;
                if(activeHop!=null){strategy=activeHop.strategyDiagnostic();if(!stopping){try{endpointEvidence="\n"+activeHop.endpointDiagnostic(ChainSettings.byeDpiEndpoint(candidate.config,candidate.engine.usesHostTun()),coreUnderlyingNetwork());}catch(Exception ignored){endpointEvidence="\nSOCKS endpoint: диагностика недоступна";}}}
                closeByeDpiHop();
            }
            if(!searchNeedsTun()&&!incomplete&&result!=null&&result.noConnection()&&!stopping&&scanOwner!=null
                    &&!scanOwner.byeDpiPreset.isEmpty()&&ScanNetwork.matches(fingerprint,ScanNetwork.current(this))){
                // Diagnose the selected strategy, not an automatic VPN fallback.
                // A working ordinary HTTPS path means the profile must be kept.
                closeByeDpiHop();
                ScanPolicy.Result ordinary=proxyScanAttempt(candidate,minimum,Long.MAX_VALUE,payload,limits,true);
                if(ordinary.ms>=0){
                    result=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,
                        ScanPolicy.STRATEGY_FAILED+" · VPN без ByeDPI доступен · "+result.note).withByeDpi();
                }else if(Checks.localNetworkFailure(ordinary.note)||!ordinary.unsuitable()){
                    result=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,
                        ScanPolicy.ORDINARY_UNVERIFIED+" · "+ordinary.note).withByeDpi();
                }
            }
            if(incomplete&&result!=null&&result.unsuitable())result=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"Не все стратегии проверены · "+result.note);
            return result==null?new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"ByeDPI: проверка остановлена / сеть изменилась"):result;
        }finally{
            long total=android.os.SystemClock.elapsedRealtime()-started;
            ByeDpiScanner hop=connectionByeDpi;
            if(hop!=null)strategy=hop.strategyDiagnostic();
            if(!stopping&&hop!=null&&result!=null&&result.ms<0){
                try{endpointEvidence="\n"+hop.endpointDiagnostic(ChainSettings.byeDpiEndpoint(candidate.config,candidate.engine.usesHostTun()),coreUnderlyingNetwork());}
                catch(Exception ignored){endpointEvidence="\nSOCKS endpoint: диагностика недоступна";}
            }
            String detail="VPN + ByeDPI · "+scanProgress+" · "+candidate.engine.name()+" · "+(throughTun?"TUN":"прокси")
                +"\nByeDPI: "+(scanHopReused?"повторное использование":"запуск / проверка стратегии")
                +" · "+(setupMs>=0?setupMs:total)+" мс\nСтратегия: "+strategy+endpointEvidence
                +"\nHTTPS: "+(result!=null&&result.ms>=0?result.ms+" мс":"нет замера")
                +" · вся проверка (включая скорость): "+total+" мс"
                +(scanProbeTiming.isEmpty()?"":"\n"+scanProbeTiming);
            android.util.Log.i("IglaScan",detail);
            if(!stopping)app.main.post(()->{if(!stopping&&app.state==State.SCANNING)app.error(detail);});
            // A failed HTTPS probe, cancellation or failed teardown invalidates
            // the scan lease. A failed speed test alone does not invalidate it.
            if(stopping||cleanupFailed||result==null||result.ms<0)closeByeDpiHop();
        }
    }

    private void awaitOrdinary() throws Exception {awaitOrdinary(5000);}
    private void awaitOrdinary(long budget) throws Exception {
        long end=android.os.SystemClock.elapsedRealtime()+budget;
        while(!stopping) {
            try { ensureOrdinaryNetwork(); return; }
            catch(IOException e) { if(android.os.SystemClock.elapsedRealtime()>=end) throw e; Thread.sleep(200); }
        }
        throw new IOException("cancelled");
    }

    private void scanAll(java.util.List<Profile> original,java.util.List<ProfileList.ScanItem> plan,double minimum,long maxPing,boolean throughTun,boolean deleteBad,java.util.Map<String,ScanPolicy.Result> completed,ScanTimeouts limits) {
        java.util.List<ScanPolicy.Result> results = new java.util.ArrayList<>();
        ScanPayload interrupted=null;
        restarting = true;
        try {
            for(ProfileList.ScanItem item:plan) {
                if(stopping) break;
                awaitOrdinary(); // verify network even before skipping a saved measurement
                final int index=item.sourceIndex;
                ScanPolicy.Result saved=completed.get(ProfileList.identity(original.get(index)));
                if(saved!=null){results.add(saved);android.util.Log.i("IglaScan","SCAN_CHECKPOINT_SKIP index="+index+" verdict="+saved.verdict);continue;}
                scanProgress=item.progress();
                if (prepare(this) != null) throw new SecurityException("VPN permission revoked");
                if (stopping) break;
                app.main.post(()->{
                    if(!stopping&&app.state==State.SCANNING){app.scanProfileId=ProfileList.identity(original.get(index));app.refresh();}
                });
                scanStage("Проверка");
                android.util.Log.i("IglaScan","GROUP_SCAN_START source_index="+index+" position="+item.totalPosition+"/"+item.totalSize+" group_position="+item.groupPosition+"/"+item.groupSize);
                final ScanPayload payload=new ScanPayload();interrupted=payload;
                ScanPolicy.Result result=null;
                boolean uncertain=false, allUnsuitable=true, timedOut=false,httpsTimedOut=false,speedTimedOut=false;
                ScanPolicy.Result speedUnknown=null, protectedUnknown=null;
                boolean certRejected=false, anyHttps=false, insecurePassed=false;
                final boolean awg=original.get(index).isAwg();
                long tcpMs=-1;
                final String hy2Notice=awg?"":app.engines.hy2Notice(original.get(index));
                if(awg){
                    closeByeDpiHop();
                    result=searchAwgUnsupported()?new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"AmneziaWG: выбранные настройки поиска DNS/транспорта не поддерживаются",false):scanAmnezia(original.get(index),minimum,maxPing,payload,limits);
                }else{
                if(!hy2Notice.isEmpty())android.util.Log.i("IglaScan",hy2Notice);
                EngineManager.ScanSelection selection=app.engines.scanCandidates(original.get(index),scanUseVpnTransport?scanTransportFields:new TransportFields());
                if("off".equals(scanRelayMode)&&!chain.enabled)tcpMs=measureTcp(original.get(index),selection.candidates.isEmpty()?null:selection.candidates.get(0));
                if(selection.fallback)android.util.Log.i("IglaScan","SCAN_COMPATIBLE_FALLBACK index="+index+" engine="+selection.candidates.get(0).engine.name()+" · "+selection.diagnostic);
                boolean combined=scanByeDpi&&!ChainSettings.udpExit(original.get(index))&&selection.candidates.stream().anyMatch(ConnectionMode::compatible);
                if(!combined)closeByeDpiHop();
                for (EngineManager.Candidate candidate: selection.candidates) {
                    if(combined&&!ConnectionMode.compatible(candidate))continue;
                    if(stopping) break;
                    scanStage("задержка · "+candidate.engine.name());
                    awaitOrdinary();
                    scanCaptureHy2=eligibleHy2(original.get(index));
                    scanCertRejected=false;
                    ScanPolicy.Result attempt;
                    try{attempt=configuredScan(candidate,original.get(index),combined,minimum,maxPing,throughTun,payload,limits);}
                    finally{scanCaptureHy2=false;}
                    certRejected|=scanCertRejected;anyHttps|=attempt.ms>=0;
                    if(attempt.verdict==ScanPolicy.Verdict.TIMEOUT){
                        timedOut=true;
                        if(attempt.ms>=0)speedTimedOut=true;else httpsTimedOut=true;
                    }
                    // One bounded speed measurement per eligible core; a negative TUN connectivity result has one independent confirmation.
                    if(attempt.verdict==ScanPolicy.Verdict.UNKNOWN) {
                        uncertain=true;
                        if(attempt.ms<0&&!attempt.unsuitable()&&
                            (Checks.localNetworkFailure(attempt.note)||attempt.note.contains(ScanPolicy.STRATEGY_FAILED)
                             ||attempt.note.contains(ScanPolicy.TUN_DNS_ERROR)||attempt.note.contains(ScanPolicy.ORDINARY_UNVERIFIED)))
                            protectedUnknown=attempt;
                    }
                    if(attempt.speedUnmeasured() && (speedUnknown==null || attempt.ms<speedUnknown.ms))
                        speedUnknown=attempt;
                    allUnsuitable &= attempt.unsuitable();
                    if(result==null || (result.ms<0&&attempt.ms>=0) || (attempt.verdict==ScanPolicy.Verdict.GOOD
                            && (result.verdict!=ScanPolicy.Verdict.GOOD || attempt.mbps>result.mbps))) {
                        result=attempt;
                        if(attempt.verdict==ScanPolicy.Verdict.GOOD) app.engines.remember(original.get(index),candidate.engine);
                    }
                    if(cleanupFailed) throw new IOException("engine cleanup failed");
                }
                if(offerHy2Scan&&certRejected&&!anyHttps&&!stopping&&!cleanupFailed&&eligibleHy2(original.get(index))){
                    Profile profile=original.get(index);
                    EngineManager.Candidate retry=app.engines.hy2InsecureCandidate(profile);
                    if(retry!=null){
                        awaitOrdinary();
                        scanStage("HY2 · повтор HTTPS без проверки сертификата");
                        // HY2 is a UDP transport and does not use ByeDPI.
                        ScanPolicy.Result attempt=configuredScan(retry,profile,false,minimum,maxPing,throughTun,payload,limits);
                        if(attempt.ms>=0){result=attempt;insecurePassed=true;anyHttps=true;
                            protectedUnknown=null;timedOut=false;uncertain=false;speedUnknown=null;
                        }
                        if(cleanupFailed)throw new IOException("engine cleanup failed");
                    }
                }
                if(protectedUnknown!=null&&!anyHttps) {
                    result=protectedUnknown;
                } else if(timedOut&&(result==null||result.verdict!=ScanPolicy.Verdict.GOOD)) {
                    long measuredPing=speedUnknown!=null?speedUnknown.ms:result!=null?result.ms:-1;
                    result=ScanPolicy.timeout(measuredPing,(httpsTimedOut&&speedTimedOut?"HTTPS и скорость":speedTimedOut?"скорость":"HTTPS")+(speedUnknown!=null?" · "+speedUnknown.note:result!=null&&result.ms>=0?" · "+result.note:""));
                } else if(result==null) result=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,"Нет совместимого ядра"+(selection.diagnostic.isEmpty()?"":" · "+selection.diagnostic));
                else if(result.verdict!=ScanPolicy.Verdict.GOOD && speedUnknown!=null)
                    result=speedUnknown; // confirmed connectivity, speed not measured; preserve it
                else if(result.verdict!=ScanPolicy.Verdict.GOOD && uncertain)
                    result=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,result.ms,result.mbps,
                        result.verdict==ScanPolicy.Verdict.UNKNOWN?result.note:"Не все ядра подтверждены",allUnsuitable);
                if(combined&&result.byeDpiUsed())result=result.safeCombined();
                else if(scanByeDpi&&!combined)result=result.withoutByeDpi(ChainSettings.udpExit(original.get(index)));
                }
                if(awg&&scanByeDpi)result=result.withoutByeDpi(true);
                final boolean offerCert=certRejected&&!anyHttps;
                if(offerCert)result=new ScanPolicy.Result(ScanPolicy.Verdict.UNKNOWN,-1,-1,offerHy2Scan?"HY2 · ошибка TLS · повтор без проверки сертификата не подтвердил HTTPS":"HY2 · ошибка проверки сертификата TLS",false);
                if (stopping) break;
                awaitOrdinary(); // do not publish or prune after a network change
                results.add(result);
                final ScanPolicy.Result measured=result;
                final boolean saveInsecure=insecurePassed;
                final long endpointMs=tcpMs;
                java.util.concurrent.Callable<Boolean> publish=() -> {
                    if (stopping || app.state != State.SCANNING) return false;
                    android.util.Log.i("IglaScan","result index="+index+" verdict="+measured.verdict+" ping_ms="+measured.ms+" speed="+measured.mbps);
                    if(!measured.speedUnmeasured() && !(measured.verdict==ScanPolicy.Verdict.TIMEOUT&&measured.ms>=0) &&
                            (measured.verdict==ScanPolicy.Verdict.UNKNOWN || measured.verdict==ScanPolicy.Verdict.FAILED || measured.verdict==ScanPolicy.Verdict.TIMEOUT)) {
                        android.util.Log.i("IglaScan","detail index="+index+" "+measured.note);
                        app.error("#"+(index+1)+" "+original.get(index).protocol+
                            (measured.verdict==ScanPolicy.Verdict.TIMEOUT?" · "+measured.note:measured.noConnection()?" · Нет соединения":measured.speedUnmeasured()?" · Скорость не измерена · "+measured.note:" · проверка не подтверждена · "+measured.note)
                            +(hy2Notice.isEmpty()?"":"\n"+hy2Notice));
                    }
                    long bytes=payload.seal();
                    app.recordTcp(original.get(index),endpointMs);
                    app.scanMeasured(original,index,measured.withBytes(bytes),deleteBad,item.progress(),saveInsecure);
                    if(saveInsecure)app.error("#"+(index+1)+" HY2 · HTTPS подтверждён без проверки сертификата · сохранено только для этого сервера");
                    android.util.Log.i("IglaScan","SCAN_PAYLOAD_COMMIT index="+index+" bytes="+bytes+" total="+app.checkpointBytes());
                    return !stopping&&app.state==State.SCANNING;
                };
                {
                    java.util.concurrent.FutureTask<Boolean> commit=new java.util.concurrent.FutureTask<>(publish);
                    app.main.post(commit);
                    try{if(!commit.get(30,java.util.concurrent.TimeUnit.SECONDS))break;}
                    catch(Exception failure){commit.cancel(false);throw failure;}
                }
            }
            closeRelayHop();closeByeDpiHop(); // release the native process before publishing scan completion
            if (!stopping && results.size() == plan.size()) app.main.post(() -> {
                if (stopping || app.state != State.SCANNING) return;
                stopping = true;
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
                app.hy2ScanOfferReady=false;
                {
                    java.util.List<Profile> retried=new java.util.ArrayList<>();
                    for(ProfileList.ScanItem item:plan)retried.add(original.get(item.sourceIndex));
                    app.scanFinished(retried,results,deleteBad);
                }
            });
        } catch (Exception | LinkageError e) {
            if (!stopping) app.main.post(() -> stopTunnel(!ScanNetwork.matches(scanNetwork,ScanNetwork.current(this))?"Сеть изменилась · проверка приостановлена · резервная копия сохранена":"Проверка прервана · непроверенные сохранены · удалённые в резервной копии"));
        } finally {
            closeRelayHop();closeByeDpiHop();
            if(interrupted!=null){
                ScanPayload pending=interrupted;
                app.main.post(()->app.accountInterruptedPayload(scanOwner,pending.seal()));
            }
            scanProgress=""; restarting = false;
        }
    }

    private static final class Verified {
        final EngineManager.Candidate candidate;
        final Checks.Result result;
        final String traffic,transportNotice;
        Verified(EngineManager.Candidate candidate,Checks.Result result,String traffic) {this(candidate,result,traffic,"");}
        Verified(EngineManager.Candidate candidate,Checks.Result result,String traffic,String transportNotice) {
            this.candidate=candidate; this.result=result; this.traffic=traffic; this.transportNotice=transportNotice;
        }
    }

    // Reuse the batch scanner's authenticated loopback proxy. No system TUN,
    // no direct traffic fallback. Failed candidates never establish a VPN.
    private Checks.Result probeSearchCandidate(EngineManager.Candidate c,State state)throws Exception{
        if(!searchNeedsTun())return probeBeforeTun(c,state,true);
        awaitOrdinary();
        stage(state,"Проверка DNS/транспорта через TUN · "+c.engine.name());
        boolean xray=c.engine.usesHostTun(),combined=connectionByeDpi!=null;
        PreflightDiagnostics diagnostics=new PreflightDiagnostics();
        try{
            String config=compileSearchTun(c.config,xray,combined);
            core=c.engine.open(this,()->{},code->{});
            core.start(diagnostics.configure(this,config,xray),xray?hostTun(combined):-1);
            if(!core.isRunning())throw new IOException("core not running");
            TunTraffic traffic=new TunTraffic(this,()->stopping||Thread.currentThread().isInterrupted());
            Checks.Result result=routedRequest(traffic::verify,connection.probeSeconds*1000L);
            requireVerified(result,"Проверка DNS/транспорта через TUN · "+c.engine.name());
            return result;
        }finally{
            connectCertRejected|=diagnostics.hy2CertificateRejected();
            try{closeScanSession();}finally{diagnostics.close();}
        }
    }

    private Checks.Result probeBeforeTun(EngineManager.Candidate c,State state) throws Exception {
        return probeBeforeTun(c,state,false);
    }
    private Checks.Result probeBeforeTun(EngineManager.Candidate c,State state,boolean search) throws Exception {
        long deadline=android.os.SystemClock.elapsedRealtime()+AlwaysOnPolicy.preflightBudgetMs(connection.probeSeconds*1000L,systemBootstrap);
        Checks.Result result=probeBeforeTunOnce(c,state,deadline,search);
        long remaining=deadline-android.os.SystemClock.elapsedRealtime();
        if(!stopping&&!cleanupFailed&&Checks.retryFastPreflight(result,remaining)){
            android.util.Log.w("IglaConnect","PREFLIGHT_RESET_RETRY engine="+c.engine.name()+" remaining_ms="+remaining);
            stage(state,"Повторная предварительная проверка · "+c.engine.name());
            Thread.sleep(600);
            if(stopping||prepare(this)!=null)throw new IOException("cancelled or VPN permission revoked");
            result=probeBeforeTunOnce(c,state,deadline,search);
        }
        requireVerified(result,"Проверка сервера без VPN · "+c.engine.name());
        android.util.Log.i("IglaConnect","PREFLIGHT_PASS engine="+c.engine.name()+" system_vpn=false https_ms="+result.ms);
        return result;
    }

    private Checks.Result probeBeforeTunOnce(EngineManager.Candidate c,State state,long deadline,boolean search) throws Exception {
        if(stopping || cleanupFailed || prepare(this)!=null) throw new IOException("VPN permission revoked");
        if(tun!=null) throw new IllegalStateException("preflight requires ordinary default network");
        awaitOrdinary();
        stage(state,"Проверка сервера без VPN · "+c.engine.name());
        XrayScanProxy proxy=new XrayScanProxy(this);
        activeScanProxy=proxy;
        PreflightDiagnostics diagnostics=new PreflightDiagnostics();
        boolean passed=false;
        String checkpoint="создание ядра";
        try {
            if(stopping) throw new IOException("cancelled");
            core=c.engine.open(this,()->{},code->{});
            checkpoint="формирование конфигурации локального прокси";
            String standalone=search?compileSearchProxy(proxy,c.config,c.engine.usesHostTun())
                :proxy.configureStandalone(c.config,c.engine.usesHostTun());
            checkpoint="запуск ядра";
            core.startProxyScan(diagnostics.configure(this,standalone,c.engine.usesHostTun()));
            checkpoint="HTTPS через локальный прокси";
            if(!core.isRunning() || tun!=null) throw new IOException("unexpected proxy scan state");
            ensureOrdinaryNetwork();
            android.util.Log.i("IglaConnect","PREFLIGHT_START engine="+c.engine.name()+" system_vpn=false");
            long remaining=deadline-android.os.SystemClock.elapsedRealtime();
            if(remaining<=0)throw new java.net.SocketTimeoutException("preflight timeout");
            long probeBudget=Math.min(remaining,connection.probeSeconds*1000L);
            android.util.Log.i("IglaConnect","PREFLIGHT_BUDGET engine="+c.engine.name()+" probe_ms="+probeBudget+" remaining_ms="+remaining);
            Checks.Result result=proxy.quickVerify(()->stopping,probeBudget);
            if(stopping) throw new IOException("cancelled");
            ensureOrdinaryNetwork();
            if(result.ms<0 && !core.connectionDiagnostic().isEmpty())
                result=new Checks.Result(-1,result.errors+"\n"+core.connectionDiagnostic(),result.valid);
            passed=result.ms>=0;
            return result;
        } finally {
            String socketEvidence="";
            if(!passed&&core!=null)try{socketEvidence=core.connectionDiagnostic();}catch(RuntimeException ignored){}
            proxy.close();
            if(activeScanProxy==proxy) activeScanProxy=null;
            try {closeScanSession();}
            finally {
                String evidence="Предварительная проверка · "+c.engine.name()+" · "+checkpoint+" · "+(passed?"PASS":"FAIL")+"\nНастройки транспорта: "+effectiveTransportSummary+"\n"+PreflightDiagnostics.configSummary(c.config,c.engine.usesHostTun())+"\nHTTPS конечного сайта через прокси (не TLS сервера):\n"+proxy.preflightTrace()+diagnostics.summary()+(socketEvidence.isEmpty()?"":"\n"+socketEvidence);
                if(!passed)connectCertRejected|=diagnostics.hy2CertificateRejected();
                diagnostics.close();
                android.util.Log.i("IglaConnect",evidence);
                if(!passed&&!stopping)app.main.post(()->app.error(evidence));
            }
        }
    }

    private void applyCountryRouting(State state) throws IOException {
        routing=requestedRouting;
        countryNotice="";
        if(!routing.countryPreset())return;
        RoutingSettings.Mode selected=routing.mode;
        if(systemLockdown()){
            selected=RoutingSettings.Mode.COUNTRY_AUTO;
            countryNotice="Маршрутизация: весь трафик через VPN (Lockdown)";
        }else if(CountryRouting.isAuto(selected)){
            selected=RoutingSettings.Mode.COUNTRY_AUTO;
            countryNotice="Маршрутизация: весь трафик через VPN (требуется подтверждение страны)";
        }else countryNotice="Маршрутизация: "+RoutingPresetEditor.label(selected)+" · остальной трафик: "+routing.fallback().name();
        routing=requestedRouting.withCountryMode(selected);
        dns.validate(routing);
        android.util.Log.i("IglaConnect",countryNotice);
    }

    private volatile ByeDpiScanner connectionByeDpi;
    private volatile SubscriptionRelay connectionRelay;
    private volatile ByeDpiScanner connectionByeDpiUdp;
    private volatile ByeDpiRuleHops connectionRuleHops;
    // Only the serial scan worker owns the cached lease; cancellation can
    // destroy the process concurrently and is checked before reusing it.
    private int scanHopPort;
    private android.net.Network scanHopNetwork;
    private String scanHopFingerprint="",scanHopStrategy="";
    private boolean scanHopReused;
    private String scanProbeTiming="";
    private void closeRelayHop(){
        SubscriptionRelay relay=connectionRelay;connectionRelay=null;if(relay!=null)relay.close();
    }
    private void closeByeDpiHop(){
        scanHopPort=0;scanHopNetwork=null;scanHopFingerprint="";scanHopStrategy="";
        ByeDpiScanner old=connectionByeDpi;connectionByeDpi=null;
        if(old!=null)old.closeHop();
        ByeDpiScanner udp=connectionByeDpiUdp;connectionByeDpiUdp=null;
        if(udp!=null)udp.closeHop();
        ByeDpiRuleHops rules=connectionRuleHops;connectionRuleHops=null;if(rules!=null)rules.close();
    }
    private ByeDpiRuleHops openRuleHops(android.net.Network network,State state)throws Exception{
        ByeDpiRuleHops hops=new ByeDpiRuleHops();connectionRuleHops=hops;
        try{hops.open(this,routing,network,connection.allowUdp,()->stopping,label->stage(state,"ByeDPI · "+label));return hops;}
        catch(Exception|LinkageError failure){connectionRuleHops=null;hops.close();throw failure;}
    }
    private void watchRuleHops(long token)throws IOException{
        final ByeDpiRuleHops hops=connectionRuleHops;
        if(hops!=null&&hops.size()>0){hops.requireNetwork(coreUnderlyingNetwork());hops.watch(()->app.main.post(()->{
            if(!stopping&&sessionGeneration==token&&connectionRuleHops==hops)stopTunnel("ByeDPI: индивидуальная стратегия остановлена");
        }));}
    }
    private boolean wantsByeDpiHop(){
        return BuildConfig.SINGLE_APK_TUN&&ConnectionMode.globalRouting(this)&&
            (liveTransportId==null?ConnectionMode.read(this)==ConnectionMode.COMBINED:new ProfileCatalog(this).byeDpi(liveTransportId));
    }
    private boolean wantsRelayHop(){
        return BuildConfig.SINGLE_APK_TUN&&ConnectionMode.read(this).vpnEnabled()
            &&!"off".equals(activeRelayMode());
    }
    private String activeRelayMode(){
        return RelaySettings.vpnMode(this,ConnectionMode.whitelistEnabled(this),liveTransportId);
    }
    private volatile String recoveryRelayLast="";
    private static final class RelaySelection {
        final String config;final Checks.Result verified;
        RelaySelection(String config,Checks.Result verified){this.config=config;this.verified=verified;}
    }
    private RelaySelection attachRelayHop(EngineManager.Candidate candidate,Profile p,String compiled,State state)throws Exception{
        return attachRelayHop(candidate,p,compiled,state,false);
    }
    private RelaySelection attachRelayHop(EngineManager.Candidate candidate,Profile p,String compiled,State state,boolean forSearch)throws Exception{
        boolean whitelist=!forSearch&&ConnectionMode.whitelistEnabled(this);
        if((!forSearch&&((!whitelist&&!ConnectionMode.globalRouting(this))||wantsByeDpiHop()))||chain.enabled)
            throw new XrayConfig.InvalidProfile("Relay: обычный VPN требует глобальной маршрутизации; другая входная цепочка несовместима");
        String mode=forSearch?scanRelayMode:activeRelayMode();
        String relayProfile=forSearch?searchTransportId:liveTransportId;
        if(!RelaySettings.AUTO.equals(mode)){
            RelaySettings cfg=RelaySettings.readVpn(this,mode,whitelist,relayProfile);
            if(cfg==null)throw new XrayConfig.InvalidProfile("Relay: параметры не заданы");
            return new RelaySelection(attachConfiguredRelay(candidate,p,compiled,state,cfg),null);
        }
        IOException failure=new IOException("Авто relay: нет совместимого доступного входа");
        java.util.List<String> modes=RelaySettings.autoModes(this,false,whitelist,relayProfile);
        // Recovery prefers another explicitly permitted carrier, not a direct path.
        String last=recoveryRelayLast;
        if(!last.isEmpty()&&modes.remove(last))modes.add(last);
        String originalSummary=effectiveTransportSummary;
        for(String selected:modes){
            if(stopping)throw new IOException("Подключение отменено");
            try{
                RelaySettings cfg=RelaySettings.readVpn(this,selected,whitelist,relayProfile);
                if(cfg==null)continue;
                stage(state,"Авто relay · "+RelaySettings.label(selected));
                String config=attachConfiguredRelay(candidate,p,compiled,state,cfg);
                effectiveTransportSummary=originalSummary+" · "+RelaySettings.label(selected);
                Checks.Result verified=forSearch?probeSearchCandidate(new EngineManager.Candidate(candidate.engine,config),state):probeBeforeTun(new EngineManager.Candidate(candidate.engine,config),state);
                effectiveTransportSummary=originalSummary;
                return new RelaySelection(config,verified);
            }catch(Exception|LinkageError unavailable){
                effectiveTransportSummary=originalSummary;
                closeRelayHop();
                if(stopping||cleanupFailed||prepare(this)!=null)throw new IOException("Подключение отменено или ядро не очищено");
                failure.addSuppressed(unavailable);
            }
        }
        throw failure;
    }
    private RelaySettings attachLocalRelay(android.net.Network network)throws Exception{
        String mode=RelaySettings.localMode(this);
        boolean auto=RelaySettings.AUTO.equals(mode);
        java.util.List<String> modes=auto?RelaySettings.autoModes(this,true,true):java.util.Collections.singletonList(mode);
        IOException failure=new IOException("Локальный relay: выбранные каналы недоступны");
        for(String selected:modes){
            if(stopping)throw new IOException("Подключение отменено");
            try{
                RelaySettings cfg=RelaySettings.readLocal(this,selected);
                if(cfg==null)throw new IOException("Локальный relay: параметры не заданы");
                stage(State.STARTING,RelaySettings.label(selected)+" · проверка канала");
                SubscriptionRelay relay=SubscriptionRelay.vpn(this,cfg,network);connectionRelay=relay;
                relay.verifyLocalCarrier();
                if(stopping)throw new IOException("Подключение отменено");
                return cfg;
            }catch(Exception|LinkageError unavailable){
                closeRelayHop();if(stopping)throw new IOException("Подключение отменено");
                if(!auto)throw unavailable;
                failure.addSuppressed(unavailable);
            }
        }
        throw failure;
    }
    private String attachConfiguredRelay(EngineManager.Candidate candidate,Profile p,String compiled,State state,RelaySettings cfg)throws Exception{
        boolean xray=candidate.engine.usesHostTun();
        if(cfg.udp&&ChainSettings.udpExit(p))return attachUdpRelayHop(p,compiled,xray,cfg,state);
        try{return ChainSettings.compileByeDpi(compiled,openTcpRelayEntry(candidate,p,compiled,state,cfg,true),xray);}
        catch(Exception|LinkageError failure){closeRelayHop();throw failure;}
    }
    private String openTcpRelayEntry(EngineManager.Candidate candidate,Profile p,String compiled,State state,RelaySettings cfg,boolean legacyPair)throws Exception{
        boolean xray=candidate.engine.usesHostTun();
        String mode=cfg.mode;
        if(ChainSettings.udpExit(p))throw new XrayConfig.InvalidProfile("Relay: следующий узел использует UDP, нужен TCP");
        String issue=legacyPair?ChainSettings.byeDpiUnsupported(compiled,xray):ChainSettings.relayTargetIssue(compiled,xray);
        if(issue!=null)throw new XrayConfig.InvalidProfile("Relay: следующий узел — "+issue);
        org.json.JSONObject exit=new org.json.JSONObject(compiled).getJSONArray("outbounds").getJSONObject(0);
        org.json.JSONObject stream=xray?exit.optJSONObject("streamSettings"):exit;
        org.json.JSONObject tls=stream==null?null:stream.optJSONObject(xray?"tlsSettings":"tls");
        boolean secure;
        if(xray){
            String security=stream==null?"":stream.optString("security");
            secure=("tls".equals(security)&&tls!=null&&!tls.optBoolean("allowInsecure",false))||"reality".equals(security)&&stream.optJSONObject("realitySettings")!=null;
        }else secure=tls!=null&&tls.optBoolean("enabled",false)&&!tls.optBoolean("insecure",false);
        if(!secure)throw new XrayConfig.InvalidProfile("Relay: нужен проверяемый TLS или REALITY внутри туннеля");
        ChainSettings.Endpoint target=ChainSettings.byeDpiEndpoint(compiled,xray);
        RelaySettings bound=cfg.forVpnTarget(target.host,target.port,false);
        awaitOrdinary();
        if(stopping)throw new IOException("cancelled");
        SubscriptionRelay relay=SubscriptionRelay.vpn(this,bound,coreUnderlyingNetwork());
        connectionRelay=relay;
        try{
            try{relay.verifyLocalCarrier();}
            catch(IOException v2Unavailable){
                closeRelayHop();
                // v1 can only be used for the exact previously configured destination.
                // Never infer a v1 server's upstream or fall back to an ordinary connection.
                if(stopping||!cfg.legacyFixedTcpMatches(target.host,target.port))throw v2Unavailable;
                relay=SubscriptionRelay.vpn(this,cfg,coreUnderlyingNetwork());connectionRelay=relay;
                if(RelaySettings.DNS.equals(cfg.mode)||RelaySettings.API.equals(cfg.mode))relay.verifyFixedCarrier();
            }
            if(stopping)throw new IOException("cancelled");
            String entry=app.engines.compileVerified(candidate.engine,relay.vpnEntry(),true);
            stage(state,RelaySettings.label(mode)+" · подключение");
            return entry;
        }catch(Exception|LinkageError failure){closeRelayHop();throw failure;}
    }
    private String attachUdpRelayHop(Profile p,String compiled,boolean xray,RelaySettings cfg,State state)throws Exception{
        boolean hy2=java.util.Arrays.asList("hy2","hysteria2").contains(p.protocol);
        if(!(hy2||(!xray&&"tuic".equals(p.protocol))))
            throw new XrayConfig.InvalidProfile("UDP relay: требуется Hysteria2 (Xray/sing-box) или TUIC (sing-box)");
        org.json.JSONObject root=new org.json.JSONObject(compiled);
        org.json.JSONObject exit=root.getJSONArray("outbounds").getJSONObject(0);
        if(!"proxy".equals(exit.optString("tag")))throw new XrayConfig.InvalidProfile("UDP relay: неизвестный выход");
        org.json.JSONObject destination,tls;
        String addressField,portField,sniField;
        if(xray){
            org.json.JSONObject stream=exit.getJSONObject("streamSettings");
            org.json.JSONObject sock=stream.optJSONObject("sockopt");
            if(!"hysteria".equals(exit.optString("protocol"))||!"hysteria".equals(stream.optString("network"))||
                !"tls".equals(stream.optString("security"))||(sock!=null&&sock.has("dialerProxy")))
                throw new XrayConfig.InvalidProfile("UDP relay: Xray Hysteria2 требует TLS и фиксированный порт без цепочки");
            destination=exit.getJSONObject("settings");
            tls=stream.optJSONObject("tlsSettings");
            addressField="address";portField="port";sniField="serverName";
            if(tls==null||tls.optBoolean("allowInsecure",false))throw new XrayConfig.InvalidProfile("UDP relay: нужна проверка TLS");
        }else{
            if(!java.util.Arrays.asList("hysteria2","tuic").contains(exit.optString("type"))||exit.has("detour")||
                exit.has("server_ports")||exit.has("hop_interval")||exit.has("dialer"))
                throw new XrayConfig.InvalidProfile("UDP relay: нужен фиксированный порт без hopping и detour");
            destination=exit;tls=exit.optJSONObject("tls");
            addressField="server";portField="server_port";sniField="server_name";
            if(tls==null||!tls.optBoolean("enabled",false)||tls.optBoolean("insecure",false))throw new XrayConfig.InvalidProfile("UDP relay: нужна проверка TLS");
        }
        String host=destination.getString(addressField);int port=destination.getInt(portField);
        RelaySettings bound=cfg.forVpnTarget(host,port,true);
        if(tls.optString(sniField,"").isEmpty())tls.put(sniField,host);
        awaitOrdinary();
        if(stopping)throw new IOException("cancelled");
        SubscriptionRelay relay=SubscriptionRelay.vpn(this,bound,coreUnderlyingNetwork());connectionRelay=relay;
        try{
            stage(state,RelaySettings.label(cfg.mode)+" · UDP вход");
            int localPort=relay.rawUdpIngress();
            if(stopping)throw new IOException("cancelled");
            destination.put(addressField,"127.0.0.1").put(portField,localPort);
            return root.toString();
        }catch(Exception|LinkageError failure){closeRelayHop();throw failure;}
    }
    private int openManualByeDpiHop(ByeDpiScanner.Strategy strategy,List<String> hosts,android.net.Network network,State state,boolean standalone)throws Exception{
        return openManualByeDpiHop(strategy,hosts,network,state,standalone,false);
    }
    private int openManualByeDpiHop(ByeDpiScanner.Strategy strategy,List<String> hosts,android.net.Network network,State state,boolean standalone,boolean udp)throws Exception{
        if(stopping||network==null||!network.equals(coreUnderlyingNetwork()))throw new IOException("ByeDPI: сеть изменилась");
        ByeDpiScanner hop=new ByeDpiScanner(this);connectionByeDpi=hop;
        try{
            if(state==State.SCANNING)scanStage("ByeDPI · "+strategy.name);
            else stage(state,"ByeDPI · "+strategy.name);
            int port=hop.openHop(strategy,network,udp);
            if(standalone)hop.verifyOpenHop(hosts,port,network,android.os.SystemClock.elapsedRealtime()+45000L);
            return port;
        }catch(Exception|LinkageError e){closeByeDpiHop();throw e;}
    }

    /** Reuse the verified snapshot first. On failure, select a bounded alternative before TUN. */
    private int openVerifiedByeDpiHop(ByeDpiScanner.Strategy cached,List<String> hosts,String fingerprint,
                                     android.net.Network network,State state)throws Exception{
        return openVerifiedByeDpiHop(cached,hosts,fingerprint,network,state,false);
    }
    private int openVerifiedByeDpiHop(ByeDpiScanner.Strategy cached,List<String> hosts,String fingerprint,
                                     android.net.Network network,State state,boolean udp)throws Exception{
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        boolean auto=ByeDpiCatalog.autoSelect(prefs);
        List<ByeDpiScanner.Strategy> candidates=new ArrayList<>();
        Set<List<String>> seen=new HashSet<>();
        if(cached!=null){candidates.add(cached);seen.add(cached.args);}
        if(auto){
            List<ByeDpiScanner.Strategy> all=ByeDpiCatalog.merged(prefs,prefs.getString("strategies",ByeDpiScanner.DEFAULT_STRATEGIES));
            // Rotate the alternatives on this network, so a bounded retry can also use new catalogue entries.
            if(all.size()>1)Collections.rotate(all,-Math.floorMod(fingerprint.hashCode(),all.size()));
            for(ByeDpiScanner.Strategy option:all)if(seen.add(option.args)){candidates.add(option);if(candidates.size()>=6)break;}
        }
        long deadline=android.os.SystemClock.elapsedRealtime()+45000L;
        StringBuilder failures=new StringBuilder();
        for(ByeDpiScanner.Strategy option:candidates){
            if(stopping||tun!=null||!network.equals(coreUnderlyingNetwork())||
                !ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))throw new IOException("ByeDPI: сеть изменилась");
            if(android.os.SystemClock.elapsedRealtime()>=deadline)break;
            ByeDpiScanner hop=new ByeDpiScanner(this);connectionByeDpi=hop;
            try{
                if(state==State.SCANNING)scanStage("ByeDPI · проверка стратегии: "+option.name);
                else stage(state,"ByeDPI · проверка стратегии: "+option.name);
                if(stopping)throw new IOException("cancelled");
                int port=hop.openHop(option,network,udp);
                hop.verifyOpenHop(hosts,port,network,deadline);
                if(stopping||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))throw new IOException("ByeDPI: сеть изменилась");
                ByeDpiCatalog.remember(prefs,fingerprint,option,hosts);
                return port;
            }catch(IOException|RuntimeException failed){
                String detail=option.name+" · "+byeDpiError(failed);
                failures.append(detail).append("\n");
                android.util.Log.e("IglaByeDPI",detail,failed);
                closeByeDpiHop();
                if(stopping||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))throw new IOException("ByeDPI: проверка остановлена");
                // A UDP-specific failure must not invalidate a cached TCP strategy.
                if(!udp&&cached!=null&&cached.args.equals(option.args))ByeDpiCatalog.forget(prefs,fingerprint);
            }
        }
        throw new IOException("ByeDPI: нет подтверждённой стратегии · "+failures);
    }
    // Isolated experiment: use the same authenticated proxy transport as the
    // preflight, fresh core and native hop for each case. Never establish TUN,
    // update the winner, remember an engine, modify a profile or scan results.
    private static final class ComparisonAbort extends IOException {
        ComparisonAbort(String reason){super(reason);}
    }
    private void comparisonGuard(android.net.Network network,String fingerprint)throws Exception{
        if(stopping||cleanupFailed||prepare(this)!=null||tun!=null)
            throw new ComparisonAbort("Сравнение остановлено / разрешение VPN недоступно");
        try{
            if(network==null||!network.equals(coreUnderlyingNetwork())||
                !ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))
                throw new ComparisonAbort("Исходная сеть изменилась");
        }catch(IOException unavailable){throw new ComparisonAbort("Исходная сеть недоступна или изменилась");}
    }
    private ByeDpiComparison.Outcome comparisonProbe(EngineManager.Candidate candidate,ByeDpiScanner.Strategy strategy,
            android.net.Network network,String fingerprint,String label)throws Exception{
        comparisonGuard(network,fingerprint);
        stage(State.STARTING,"Сравнение ByeDPI · "+candidate.engine.name()+" · "+label);
        XrayScanProxy proxy=null;
        PreflightDiagnostics diagnostics=new PreflightDiagnostics();
        ByeDpiScanner hop=null;
        String config=candidate.config,phase="подготовка",detail="",trace="",hopDetail="",coreDetail="",logs="";
        long ms=-1;
        ByeDpiComparison.Status status=ByeDpiComparison.Status.ERROR;
        try{
            if(strategy!=null){
                phase="запуск SOCKS ByeDPI";
                if(stopping)throw new IOException("cancelled");
                hop=new ByeDpiScanner(this);connectionByeDpi=hop;
                ByeDpiScanner.Strategy actual=ByeDpiPresets.resolve(strategy,
                    ChainSettings.byeDpiEndpoint(candidate.config,candidate.engine.usesHostTun()).sni);
                int port=hop.openHop(actual,network);
                // Do not run a direct HTTPS test: the selected VPN endpoint,
                // not a public site's standalone TLS, is the subject.
                phase="компиляция цепочки";
                Profile local=Profile.parse("socks://127.0.0.1:"+port+"#ByeDPI");
                String entry=app.engines.compileVerified(candidate.engine,local,true);
                config=ChainSettings.compileByeDpi(config,entry,candidate.engine.usesHostTun());
            }
            comparisonGuard(network,fingerprint);
            phase="локальный HTTPS-прокси";
            proxy=new XrayScanProxy(this);activeScanProxy=proxy;
            String standalone=proxy.configureStandalone(config,candidate.engine.usesHostTun());
            phase="запуск ядра";
            core=candidate.engine.open(this,()->{},code->{});
            core.startProxyScan(diagnostics.configure(this,standalone,candidate.engine.usesHostTun()));
            if(!core.isRunning()||tun!=null)throw new IOException("unexpected proxy scan state");
            comparisonGuard(network,fingerprint);
            phase="сквозной HTTPS";
            Checks.Result ping=proxy.quickVerify(()->stopping,ByeDpiComparison.HTTPS_BUDGET_MS);
            trace=proxy.preflightTrace();
            ms=ping.ms;
            detail=ping.errors;
            coreDetail=core.connectionDiagnostic();
            if(hop!=null&&!stopping)hopDetail=hop.liveDiagnostic()+" · "+hop.strategyDiagnostic()
                +(ping.ms<0?"\n"+hop.endpointDiagnostic(ChainSettings.byeDpiEndpoint(candidate.config,candidate.engine.usesHostTun()),network):"");
            // A completed CONNECT is only local; the remote TLS and HTTP
            // response are still required for PASS. Local setup/IPC errors
            // are not evidence that a packet-modification strategy failed.
            boolean localOk=core.isRunning()&&(hop==null||(hop.isHopRunning()&&hopDetail.startsWith("SOCKS=OK")))&&
                !hopDetail.matches("(?s).*failures=[1-9][0-9]*.*")&&
                !Checks.localNetworkFailure(detail+"\n"+coreDetail);
            if(ms>=0&&localOk)status=ByeDpiComparison.Status.PASS;
            else if(ping.valid&&localOk&&trace.contains("destination-"))status=ByeDpiComparison.Status.FAIL;
        }catch(ComparisonAbort abort){throw abort;}
        catch(Exception|LinkageError failure){
            detail=phase+" · "+safeReason(failure);
            if(hop!=null&&!stopping)hopDetail=hop.liveDiagnostic();
        }finally{
            if(proxy!=null)proxy.close();
            if(activeScanProxy==proxy)activeScanProxy=null;
            try{
                logs=diagnostics.summary();
                closeScanSession();
            }finally{
                diagnostics.close();
                closeByeDpiHop();
            }
        }
        comparisonGuard(network,fingerprint);
        String evidence=PreflightDiagnostics.configSummary(config,candidate.engine.usesHostTun())+
            (detail.isEmpty()?"":"\n"+detail)+(trace.isEmpty()?"":"\n"+trace)+
            (hopDetail.isEmpty()?"":"\n"+hopDetail)+(coreDetail.isEmpty()?"":"\n"+coreDetail)+"\n"+logs;
        return new ByeDpiComparison.Outcome(status,ms,evidence);
    }
    private void appendComparison(StringBuilder summary,String engine,String label,ByeDpiComparison.Outcome result){
        String line=label+" · "+result.summary();
        summary.append(line).append("\n");
        String evidence="Сравнение ByeDPI · "+engine+" · "+line+"\n"+result.detail;
        android.util.Log.i("IglaByeDPI",evidence);
        app.main.post(()->app.error(evidence));
    }
    private void checkUdpRoutes(UdpRouteEvidence.Request request){
        StringBuilder detail=new StringBuilder();
        try{
            awaitOrdinary();
            android.net.Network underlying=coreUnderlyingNetwork();
            comparisonGuard(underlying,request.fingerprint);
            connection=new SettingsRepository(this).connection();
            if(!connection.serialize().equals(request.connectionSnapshot))throw new IOException("Настройки соединения изменились");
            if(!connection.allowUdp||connection.ipMode==ConnectionSettings.IpMode.IPV6){
                throw new XrayConfig.InvalidProfile("IPv4 UDP отключён");
            }
            // Deliberately test the selected ordinary VPN outbound, not the
            // hybrid rules being edited. Only the igLA UID enters this TUN.
            List<EngineManager.Candidate> candidates=app.engines.candidates(request.profile,request.mode);
            if(candidates.isEmpty())throw new XrayConfig.InvalidProfile("Нет совместимого ядра");
            for(EngineManager.Candidate candidate:candidates){
                if(request.cancelled||stopping)throw new IOException("Отмена");
                comparisonGuard(underlying,request.fingerprint);
                String engine=candidate.engine.name();boolean xray=candidate.engine.usesHostTun();
                for(UdpRouteEvidence.Row row:request.rows)if(!row.endpoint.isEmpty())row.vpnResults.put(engine,false);
                try{
                    stage(State.STARTING,"UDP/TUN · "+engine);
                    ConnectionSettings.Adapted adapted=app.engines.compileOutboundWithConsent(request.profile,candidate.engine,candidate.config,connection);
                    String config=ConnectionSettings.compile(adapted.config,xray,connection);
                    core=candidate.engine.open(this,()->{},code->{});
                    int fd=xray?hostTun():-1;
                    if(request.cancelled||stopping)throw new IOException("Отмена");
                    core.start(config,fd);
                    if(tun==null||!core.isRunning())throw new IOException("TUN не запущен");
                    TunTraffic traffic=new TunTraffic(this,()->stopping||request.cancelled||!core.isRunning());
                    android.net.Network vpn=traffic.awaitVpn();
                    for(UdpRouteEvidence.Row row:request.rows){
                        if(row.endpoint.isEmpty())continue;
                        if(request.cancelled||stopping||!underlying.equals(coreUnderlyingNetwork()))throw new IOException("Сеть изменилась или проверка остановлена");
                        stage(State.STARTING,"UDP/TUN · "+engine+" · "+row.endpoint);
                        boolean success=traffic.verifyStun(row.endpoint,vpn);
                        row.vpnResults.put(engine,success);
                    }
                }catch(Exception|LinkageError unavailable){
                    // A partial candidate run is not enough to propose a VPN rule.
                    for(UdpRouteEvidence.Row row:request.rows)if(!row.endpoint.isEmpty())row.vpnResults.put(engine,false);
                    detail.append(engine).append(" · TUN/UDP не подтверждён\n");
                }finally{
                    try{closeScanSession();}catch(Exception|LinkageError failure){cleanupFailed=true;throw new IOException("Ошибка остановки тестового TUN",failure);}
                }
                if(request.cancelled||stopping)throw new IOException("Отмена");
                awaitOrdinary();comparisonGuard(underlying,request.fingerprint);
            }
            for(UdpRouteEvidence.Row row:request.rows)
                row.vpn=!row.endpoint.isEmpty()&&row.vpnResults.size()==candidates.size()&&!row.vpnResults.containsValue(false);
            request.completed=true;request.detail=detail.toString();
        }catch(XrayConfig.InvalidProfile unavailable){request.completed=true;request.detail="VPN/TUN не проверен: "+unavailable.getMessage();}
        catch(Exception|LinkageError failure){request.detail="UDP/TUN не завершён";}
        if(!stopping)app.main.post(()->{if(!stopping)stopTunnel(null,request.completed?"Проверка UDP завершена":"Проверка UDP прервана");});
    }

    private void compareByeDpi(ByeDpiComparison.Request request){
        StringBuilder summary=new StringBuilder("Сервер: ").append(ProfileList.displayName(request.profile))
            .append("\nHTTPS через прокси, без TUN · 12 с на вариант.\n");
        String completion="Сравнение ByeDPI завершено · результаты в журнале";
        try{
            awaitOrdinary();
            android.net.Network network=coreUnderlyingNetwork();
            String fingerprint=ScanNetwork.current(this);
            comparisonGuard(network,fingerprint);
            android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
            List<String> hosts=ByeDpiScanner.hosts(prefs.getString("hosts",ByeDpiScanner.DEFAULT_HOSTS));
            ByeDpiScanner.Strategy cached=ByeDpiCatalog.verified(prefs,fingerprint,hosts);
            List<ByeDpiScanner.Strategy> catalog=ByeDpiCatalog.merged(prefs,prefs.getString("strategies",ByeDpiScanner.DEFAULT_STRATEGIES));
            ByeDpiScanner.Strategy selected=ByeDpiPresets.selected(ProfileCatalog.preset(this,ProfileCatalog.Use.VPN));
            ByeDpiComparison.Plan plan=ByeDpiComparison.plan(selected!=null?selected:cached,catalog);
            EngineManager.ScanSelection selection=app.engines.connectSelection(request.profile,request.engineMode);
            ConnectionSettings options=new SettingsRepository(this,false).connection();
            boolean attempted=false;
            for(EngineManager.Candidate option:selection.candidates){
                comparisonGuard(network,fingerprint);
                if(!ConnectionMode.compatible(option))continue;
                attempted=true;
                String engine=option.engine.name();
                summary.append("\n").append(engine).append("\n");
                EngineManager.Candidate candidate;
                try{
                    ConnectionSettings.Adapted adapted=app.engines.compileOutboundWithConsent(request.profile,option.engine,option.config,options);
                    candidate=new EngineManager.Candidate(option.engine,adapted.config);
                    if(!ConnectionMode.compatible(candidate))throw new XrayConfig.InvalidProfile("Настройки транспорта несовместимы с ByeDPI");
                    summary.append("Транспорт: ").append(options.outboundOptionsSummary());
                    if(adapted.omitted!=0)summary.append(" · без ").append(ConnectionSettings.optionalNames(adapted.omitted));
                    summary.append("\n");
                }catch(Exception invalid){
                    summary.append("Ошибка конфигурации · ").append(safeReason(invalid)).append("\n");continue;
                }
                ByeDpiComparison.Outcome direct=comparisonProbe(candidate,null,network,fingerprint,"Обычный VPN");
                appendComparison(summary,engine,"Обычный VPN",direct);
                ByeDpiComparison.Outcome control=comparisonProbe(candidate,ByeDpiComparison.CONTROL,network,fingerprint,"Без модификации");
                appendComparison(summary,engine,"ByeDPI без модификации",control);
                String currentLabel=plan.currentLabel()+" · "+ByeDpiComparison.label(plan.current);
                ByeDpiComparison.Outcome current=plan.current==null?ByeDpiComparison.Outcome.skipped():
                    plan.current.args.isEmpty()?new ByeDpiComparison.Outcome(control.status,control.ms,"Текущая стратегия совпадает с контрольной; использован её результат."):
                    comparisonProbe(candidate,plan.current,network,fingerprint,currentLabel);
                appendComparison(summary,engine,currentLabel,current);
                String alternateLabel="Альтернатива · "+ByeDpiComparison.label(plan.alternative);
                ByeDpiComparison.Outcome alternate=plan.alternative==null?ByeDpiComparison.Outcome.skipped():
                    comparisonProbe(candidate,plan.alternative,network,fingerprint,alternateLabel);
                appendComparison(summary,engine,alternateLabel,alternate);
                comparisonGuard(network,fingerprint);
                summary.append("Вывод: ").append(ByeDpiComparison.conclusion(direct,control,current,alternate)).append("\n");
            }
            if(!attempted)summary.append("Нет совместимого ядра. ").append(selection.diagnostic).append("\n");
        }catch(Exception|LinkageError failure){
            completion="Сравнение ByeDPI прервано";
            summary.append("\nПрервано: ").append(failure instanceof ComparisonAbort?failure.getMessage():safeReason(failure));
        }finally{closeByeDpiHop();}
        if(!stopping){
            final String report=summary.toString(),done=completion;
            app.main.post(()->{
                if(stopping)return;
                app.error(report);
                app.pendingByeDpiComparisonReport=report;
                stopTunnel(null,done);
            });
        }
    }

    // A null pool means the user selected a manual preset or no routing country.
    // An empty country pool deliberately never falls back to untested presets.
    private List<ByeDpiScanner.Strategy> countryByeDpiCandidates(State state,String fingerprint){
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        String key=state==State.SCANNING&&scanOwner!=null?scanOwner.byeDpiPreset:searchSession?searchByeDpiPreset:liveTransportId==null?ProfileCatalog.preset(this,ProfileCatalog.Use.VPN):ByeDpiCatalog.prefs(this).getString(ProfileCatalog.presetKey(liveTransportId),"");
        if(!key.isEmpty())return null;
        RoutingSettings.Mode mode=state==State.SCANNING?new SettingsRepository(this).routing().mode:requestedRouting.mode;
        String country=CountryByeDpi.country(mode);
        if(country.isEmpty())return null;
        return CountryByeDpi.confirmed(prefs,country,fingerprint);
    }
    private String attachByeDpiHop(EngineManager.Candidate candidate,Profile profile,String compiled,State state)throws Exception{
        return attachByeDpiHop(candidate,profile,compiled,state,null);
    }
    private String attachByeDpiHop(EngineManager.Candidate candidate,Profile profile,String compiled,State state,ByeDpiScanner.Strategy forced)throws Exception{
        if(chain.enabled)throw new XrayConfig.InvalidProfile("ByeDPI нельзя совмещать с другой цепочкой");
        String unsupported=ChainSettings.byeDpiUnsupported(compiled,candidate.engine.usesHostTun());
        if(unsupported!=null)throw new XrayConfig.InvalidProfile("ByeDPI: "+unsupported);
        awaitOrdinary();
        String network=ScanNetwork.current(this);
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        List<String> hosts=ByeDpiScanner.hosts(prefs.getString("hosts",ByeDpiScanner.DEFAULT_HOSTS));
        boolean scan=state==State.SCANNING;
        String key=scan&&scanOwner!=null?scanOwner.byeDpiPreset:searchSession?searchByeDpiPreset:liveTransportId==null?ProfileCatalog.preset(this,ProfileCatalog.Use.VPN):ByeDpiCatalog.prefs(this).getString(ProfileCatalog.presetKey(liveTransportId),"");
        ChainSettings.Endpoint endpoint=ChainSettings.byeDpiEndpoint(compiled,candidate.engine.usesHostTun());
        ByeDpiScanner.Strategy manual=ByeDpiPresets.resolve(forced!=null?forced:ByeDpiPresets.selected(key),endpoint.sni);
        ByeDpiScanner.Strategy strategy=manual!=null?manual:ByeDpiCatalog.verified(prefs,network,hosts);
        try{
            android.net.Network underlying=coreUnderlyingNetwork();
            // Only live Xray connections need a pinned server address: use
            // the same config for preflight and TUN, without changing scans.
            if(!scan&&candidate.engine.usesHostTun()){
                compiled=ChainSettings.pinXrayByeDpiEndpoint(compiled,underlying);
                if(stopping||!underlying.equals(coreUnderlyingNetwork()))
                    throw new IOException("ByeDPI: сеть изменилась");
            }
            int port;
            String encoded=strategy==null?"":ByeDpiCatalog.encode(strategy);
            ByeDpiScanner hop=connectionByeDpi;
            if(scan&&manual==null&&ScanByeDpiReuse.canReuse(scanHopPort,!stopping&&hop!=null&&hop.isHopRunning(),
                    scanHopNetwork,underlying,scanHopFingerprint,network,scanHopStrategy,encoded)){
                scanHopReused=true;
                port=scanHopPort;
            }else{
                closeByeDpiHop();
                if(stopping)throw new IOException("cancelled");
                port=manual==null?openVerifiedByeDpiHop(strategy,hosts,network,underlying,state):openManualByeDpiHop(manual,hosts,underlying,state,false);
                if(scan){
                    ByeDpiScanner.Strategy winner=manual!=null?manual:ByeDpiCatalog.verified(prefs,network,hosts);
                    scanHopPort=port;scanHopNetwork=underlying;scanHopFingerprint=network;
                    scanHopStrategy=winner==null?"":ByeDpiCatalog.encode(winner);
                }
            }
            Profile local=Profile.parse("socks://127.0.0.1:"+port+"#ByeDPI");
            String entry=app.engines.compileVerified(candidate.engine,local,true);
            // ByeDPI-specific experimental chain preserves the configured Vision flow.
            return ChainSettings.compileByeDpi(compiled,entry,candidate.engine.usesHostTun());
        }catch(Exception | LinkageError failure){closeByeDpiHop();throw failure;}
    }

    /** A separate UDP-only route uses an independently protected SOCKS process. */
    private String independentUdpEvidence="";
    private int openIndependentUdp(int count,android.net.Network network,State state)throws Exception{
        independentUdpEvidence="";
        if(stopping||count<ByeDpiUdpStrategy.AUTO||count==ByeDpiUdpStrategy.SHARED||count>20||network==null||!network.equals(coreUnderlyingNetwork()))
            throw new IOException("ByeDPI UDP: сеть или стратегия изменились");
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        final boolean auto=count==ByeDpiUdpStrategy.AUTO;
        String fingerprint=ScanNetwork.current(this);
        java.net.InetAddress endpoint=null;
        if(auto){
            if(fingerprint.isEmpty())throw new IOException("ByeDPI UDP: исходная сеть недоступна");
            for(java.net.InetAddress address:network.getAllByName("stun.l.google.com"))
                if(address instanceof java.net.Inet4Address){endpoint=address;break;}
            if(endpoint==null)throw new IOException("ByeDPI UDP: STUN IPv4 недоступен");
        }
        java.util.Collection<Integer> candidates=auto?ByeDpiUdpStrategy.candidates(prefs,fingerprint):Collections.singletonList(count);
        long deadline=android.os.SystemClock.elapsedRealtime()+45000L;
        int tried=0;StringBuilder failures=new StringBuilder();
        for(int candidate:candidates){
            if(stopping||!network.equals(coreUnderlyingNetwork())||(auto&&!ScanNetwork.matches(fingerprint,ScanNetwork.current(this))))
                throw new IOException("ByeDPI UDP: сеть изменилась или подбор отменён");
            if(android.os.SystemClock.elapsedRealtime()>=deadline)break;
            ByeDpiScanner hop=new ByeDpiScanner(this);connectionByeDpiUdp=hop;
            boolean accepted=false;
            try{
                stage(state,"ByeDPI UDP · "+(++tried)+"/"+candidates.size()+" · "+ByeDpiUdpStrategy.label(candidate));
                ByeDpiScanner.Strategy strategy=new ByeDpiScanner.Strategy("UDP fake "+candidate,
                    candidate==0?Collections.emptyList():java.util.Arrays.asList("--udp-fake",Integer.toString(candidate)));
                int port=hop.openHop(strategy,network,true);
                long ms=-1;
                if(auto){
                    long first=hop.verifyUdpStun(port,network,endpoint);
                    long second=hop.verifyUdpStun(port,network,endpoint);
                    ms=(first+second)/2;
                }
                hop.requireUnderlyingNetwork(network);
                if(stopping||(auto&&!ScanNetwork.matches(fingerprint,ScanNetwork.current(this))))throw new IOException("Подбор отменён");
                if(auto)ByeDpiUdpStrategy.remember(prefs,fingerprint,candidate);
                independentUdpEvidence=ByeDpiUdpStrategy.label(candidate)+(auto?" · STUN через SOCKS 2/2 · "+ms+" мс":" · UDP ASSOCIATE OK");
                android.util.Log.i("IglaByeDPI","UDP · "+independentUdpEvidence);
                accepted=true;return port;
            }catch(IOException|RuntimeException failure){
                String detail=ByeDpiUdpStrategy.label(candidate)+" · "+byeDpiError(failure);
                failures.append(detail).append("\n");
                android.util.Log.w("IglaByeDPI","UDP · "+detail);
                if(!auto)throw failure;
            }finally{
                if(!accepted){connectionByeDpiUdp=null;hop.closeHop();}
            }
        }
        if(auto&&!stopping&&ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))ByeDpiUdpStrategy.forget(prefs);
        throw new IOException("ByeDPI UDP: STUN не подтверждён · "+tried+"/"+candidates.size()+"\n"+failures);
    }
    private void watchIndependentUdp(long token){
        final ByeDpiScanner hop=connectionByeDpiUdp;
        if(hop!=null)hop.watchHopExit(()->app.main.post(()->{
            if(!stopping&&sessionGeneration==token&&connectionByeDpiUdp==hop)stopTunnel("ByeDPI UDP: локальный прокси остановлен");
        }));
    }
    private int openParallelByeDpi(State state,boolean udp)throws Exception{
        awaitOrdinary();
        android.net.Network network=coreUnderlyingNetwork();
        String fingerprint=ScanNetwork.current(this);
        if(fingerprint.isEmpty())throw new IOException("ByeDPI: исходная сеть недоступна");
        android.content.SharedPreferences prefs=ByeDpiCatalog.prefs(this);
        List<String> hosts=ByeDpiScanner.hosts(prefs.getString("hosts",ByeDpiScanner.DEFAULT_HOSTS));
        ByeDpiScanner.Strategy manual=ByeDpiPresets.resolve(
            ByeDpiPresets.selected(ProfileCatalog.preset(this,ProfileCatalog.Use.BYEDPI)),
            hosts.isEmpty()?"":hosts.get(0));
        return manual!=null?openManualByeDpiHop(manual,hosts,network,state,true,udp):
            openVerifiedByeDpiHop(ByeDpiCatalog.verified(prefs,fingerprint,hosts),hosts,fingerprint,network,state,udp);
    }

    private Verified attempt(EngineManager.Candidate c, Profile p, State state, boolean checkOnly) throws Exception {
        closeRelayHop();closeByeDpiHop();
        if(checkOnly)validateSearchCandidate(c);
        if(!BuildConfig.SINGLE_APK_TUN) return attemptLegacy(c,p,state,checkOnly);
        long startedAt=android.os.SystemClock.elapsedRealtime();
        effectiveTransportSummary=connection.outboundOptionsSummary();
        effectiveTransportNotice="";
        final ByeDpiUdpPolicy byeUdp=ByeDpiUdpPolicy.readVpn(ByeDpiCatalog.prefs(this));
        Checks.Result preflight=null;
        // Compile once so the same TCP/Mux options are verified before and after TUN.
        boolean requestedByeDpi=checkOnly?scanByeDpi:wantsByeDpiHop();
        if(!checkOnly||scanUseVpnTransport||requestedByeDpi){
            // Recovery may supply a previously compiled candidate. Recompile from the profile.
            boolean requestedRelay=checkOnly?!"off".equals(scanRelayMode):wantsRelayHop();
            if(requestedRelay&&chain.enabled)throw new XrayConfig.InvalidProfile("Выключите отдельный relay: вход задан цепочкой");
            if(checkOnly&&requestedByeDpi&&(chain.enabled||requestedRelay))throw new XrayConfig.InvalidProfile("ByeDPI несовместим с выбранной входной цепочкой поиска");
            String rawBase=(requestedByeDpi||requestedRelay)?app.engines.compileVerified(c.engine,p,true,checkOnly?scanUseVpnTransport?scanTransportFields:new TransportFields():liveTransportFields):c.config;
            String unsupported=requestedByeDpi&&!chain.enabled?ChainSettings.byeDpiUnsupported(rawBase,c.engine.usesHostTun()):null;
            boolean udpTransport=ChainSettings.udpExit(p);
            boolean useByeDpi=requestedByeDpi&&!udpTransport&&!chain.enabled&&unsupported==null;
            if(useByeDpi&&byeUdp==ByeDpiUdpPolicy.DIRECT&&systemLockdown())
                throw new XrayConfig.InvalidProfile("ByeDPI: прямой UDP запрещён в Lockdown");
            String base=chain.enabled?app.engines.compileVerified(c.engine,p,true,checkOnly?scanUseVpnTransport?scanTransportFields:new TransportFields():liveTransportFields):rawBase;
            String hy2Notice=app.engines.hy2Notice(p);
            if(!hy2Notice.isEmpty())android.util.Log.i("IglaConnect",hy2Notice);
            String requestedOptions=connection.outboundOptionsSummary();
            android.util.Log.i("IglaConnect","TRANSPORT_OPTIONS engine="+c.engine.name()+" requested="+requestedOptions);
            String configured;
            try {
                ConnectionSettings.Adapted adapted=checkOnly?new ConnectionSettings.Adapted(scanUseVpnTransport?ConnectionSettings.compileOutbound(base,c.engine.usesHostTun(),connection):base,0):app.engines.compileOutboundWithConsent(p,c.engine,base,connection);
                configured=adapted.config;
                if(adapted.omitted!=0){
                    effectiveTransportNotice="Без "+ConnectionSettings.optionalNames(adapted.omitted)+" · по разрешению сервера";
                    effectiveTransportSummary=connection.withOptionalMask(connection.optionalMask()&~adapted.omitted).outboundOptionsSummary()+" · "+effectiveTransportNotice;
                    android.util.Log.i("IglaConnect","TRANSPORT_ADAPTED engine="+c.engine.name()+" "+effectiveTransportNotice);
                    final String notice=c.engine.name()+" · "+effectiveTransportNotice;
                    if(!stopping)app.main.post(()->app.error(notice));
                }
            } catch (XrayConfig.InvalidProfile failure) {
                String evidence=c.engine.name()+" · Настройки транспорта: "+requestedOptions+" · "+safeReason(failure);
                android.util.Log.w("IglaConnect",evidence);
                if(!stopping)app.main.post(()->app.error(evidence));
                throw failure;
            }
            if(requestedRelay){
                RelaySelection selected=attachRelayHop(c,p,configured,state,checkOnly);
                configured=selected.config;preflight=selected.verified;
                String label=RelaySettings.label(connectionRelay==null?activeRelayMode():connectionRelay.settings.mode);
                effectiveTransportNotice+=(effectiveTransportNotice.isEmpty()?"":" · ")+"Вход: "+label;
                effectiveTransportSummary+=" · "+label;
            }
            if(requestedByeDpi&&!useByeDpi){
                String notice=udpTransport&&!chain.enabled?"только vpn":"VPN без ByeDPI: "+(chain.enabled?"уже задана цепочка":unsupported);
                effectiveTransportNotice+=(effectiveTransportNotice.isEmpty()?"":" · ")+notice;
            }
            if(chain.enabled){
                if(chainEntries.isEmpty())throw new XrayConfig.InvalidProfile("Входной сервер отсутствует");
                configured=compileSelectedChain(c,p,configured,state,checkOnly);
            }
            if(useByeDpi){
                effectiveTransportNotice=(effectiveTransportNotice.isEmpty()?"":effectiveTransportNotice+" · ")+"Вход: ByeDPI";
                effectiveTransportSummary+=" · ByeDPI";
                String fingerprint=ScanNetwork.current(this);
                List<ByeDpiScanner.Strategy> pool=countryByeDpiCandidates(state,fingerprint);
                if(pool==null)configured=attachByeDpiHop(c,p,configured,state);
                else{
                    if(pool.isEmpty())throw new IOException("ByeDPI: сначала найдите рабочие стратегии страны маршрутизации");
                    String raw=configured;
                    Exception last=null;
                    for(ByeDpiScanner.Strategy option:pool){
                        if(stopping||cleanupFailed||!ScanNetwork.matches(fingerprint,ScanNetwork.current(this)))throw new IOException("ByeDPI: сеть изменилась / остановлено");
                        try{
                            String chained=attachByeDpiHop(c,p,raw,state,option);
                            preflight=checkOnly?probeSearchCandidate(new EngineManager.Candidate(c.engine,chained),state):probeBeforeTun(new EngineManager.Candidate(c.engine,chained),state);
                            configured=chained;
                            break;
                        }catch(Exception failed){
                            last=failed;closeByeDpiHop();
                            final String evidence=option.name+" · "+byeDpiError(failed);
                            if(!stopping)app.main.post(()->app.error(evidence));
                        }
                    }
                    if(preflight==null)throw new IOException("VPN + ByeDPI: ни одна подтверждённая стратегия не прошла проверку сервера",last);
                }
            }
            c=new EngineManager.Candidate(c.engine,configured);
        }
        if(preflight==null)preflight=checkOnly?probeSearchCandidate(c,state):probeBeforeTun(c,state);
        final long preflightMs=preflight.ms;
        if(checkOnly) return new Verified(c,preflight,"");
        if(stopping || cleanupFailed || prepare(this)!=null) throw new IOException("VPN permission revoked");
        ensureOrdinaryNetwork();
        applyCountryRouting(state);
        final boolean hybrid=ConnectionMode.read(this)==ConnectionMode.HYBRID&&RoutingPresetEditor.editable(routing.mode);
        final boolean modernUdp=hybrid||(ConnectionMode.read(this)==ConnectionMode.VPN&&RoutingPresetEditor.editable(routing.mode));
        ByeDpiUdpPolicy hybridUdp=modernUdp?ByeDpiUdpPolicy.read(ByeDpiCatalog.prefs(this)):null;
        if(hybrid&&systemLockdown())throw new IOException("Гибридная маршрутизация недоступна в Lockdown");
        if(routing.hasAppRules()&&systemLockdown())throw new IOException("Правила приложений недоступны в Lockdown");
        if(modernUdp&&!connection.allowUdp)hybridUdp=ByeDpiUdpPolicy.BLOCK;
        if(modernUdp&&systemLockdown()&&(hybridUdp!=ByeDpiUdpPolicy.VPN||!routing.activeUdpRules().isEmpty()))
            throw new IOException("UDP-исключения и альтернативный выход UDP недоступны в Lockdown");
        if(modernUdp&&!hybrid&&hybridUdp==ByeDpiUdpPolicy.VPN&&!ByeDpiUdpPolicy.supports(p))hybridUdp=ByeDpiUdpPolicy.BLOCK;
        if(hybrid&&hybridUdp==ByeDpiUdpPolicy.VPN&&!ByeDpiUdpPolicy.supports(p))
            throw new IOException("Гибрид: выбранный сервер не поддерживает UDP VPN; выберите другую политику UDP");
        final boolean hybridLocalUdp=hybrid&&connection.allowUdp&&(hybridUdp==ByeDpiUdpPolicy.BYEDPI||routing.usesDefaultByeDpiUdp());
        int parallelPort=0;
        final int udpCount=ByeDpiUdpStrategy.read(ByeDpiCatalog.prefs(this));
        if(hybrid&&(routing.usesDefaultByeDpi()||(hybridLocalUdp&&udpCount==ByeDpiUdpStrategy.SHARED)))
            parallelPort=openParallelByeDpi(state,hybridLocalUdp&&udpCount==ByeDpiUdpStrategy.SHARED);
        final int udpPort=hybridLocalUdp?(udpCount==ByeDpiUdpStrategy.SHARED?parallelPort:openIndependentUdp(udpCount,coreUnderlyingNetwork(),state)):0;
        final ByeDpiRuleHops ruleHops=hybrid?openRuleHops(coreUnderlyingNetwork(),state):null;
        if(ruleHops!=null&&ruleHops.size()>0)effectiveTransportNotice+=" · индивидуальных стратегий "+ruleHops.size();
        if(hybridLocalUdp)effectiveTransportNotice+=" · UDP: "+(udpCount==ByeDpiUdpStrategy.SHARED?ByeDpiUdpStrategy.label(udpCount):independentUdpEvidence);
        if(hybrid)effectiveTransportNotice+=(effectiveTransportNotice.isEmpty()?"":" · ")+"Гибрид: отдельные выходы · UDP: "+hybridUdp.label;
        else if(routing.usesByeDpi()||routing.usesByeDpiUdp())effectiveTransportNotice+=(effectiveTransportNotice.isEmpty()?"":" · ")+"Правила ByeDPI: блокируются вне гибридного режима";
        if(modernUdp&&!hybrid)effectiveTransportNotice+=(effectiveTransportNotice.isEmpty()?"":" · ")+"UDP: "+(hybridUdp==ByeDpiUdpPolicy.BYEDPI?ByeDpiUdpPolicy.BLOCK.label:hybridUdp.label);
        if(stopping)throw new IOException("cancelled");
        activeAdapter=c.engine;
        String engine=c.engine.name();
        stage(state,"Сервер доступен · включение VPN · "+engine);
        long token=++sessionGeneration;
        core=c.engine.open(this,()->{
            if(!restarting && !stopping && sessionGeneration==token) app.main.post(()->{
                if(!restarting && !stopping && sessionGeneration==token) engineStopped(engine);
            });
        },code->app.main.post(()->{if(sessionGeneration==token) app.error(engine+" · код "+code);}));
        if(stopping) throw new IOException("cancelled");
        android.util.Log.i("IglaConnect","TUN_START_AFTER_PREFLIGHT engine="+engine);
        ProviderGeoStore.Source provider=new ProfileCatalog(this).providerGeoForTransport(liveTransportId);
         GeoStore.Snapshot geo=GeoStore.needed(routing)?(provider==null?GeoStore.open(this):ProviderGeoStore.open(this,provider)):null;
        app.lastDnsAttempt=null;
        String liveConfig=RoutingManager.compile(c.config,c.engine.usesHostTun(),routing,geo,parallelPort,hybridUdp,true,udpPort,ruleHops);
        final ByeDpiScanner combinedHop=connectionByeDpi;
        final boolean combined=combinedHop!=null;
        if(combined)combinedHop.requireUnderlyingNetwork(coreUnderlyingNetwork());
        final boolean automaticDns=dns.enabled&&!dns.split&&!systemLockdown()&&DnsManager.canAutoSplit(routing,dns,hybrid);
        if(dns.enabled&&dns.vpnNetworkDirect()&&systemLockdown())
            throw new IOException("DNS сети напрямую недоступен в Lockdown");
        final DnsSettings.Endpoint operatorDns=(dns.vpnSource==DnsSettings.Source.NETWORK||dns.enabled&&!systemLockdown())?
            DnsManager.ordinaryEndpoint(this,coreUnderlyingNetwork()):null;
        liveConfig=DnsManager.compileLive(liveConfig,c.engine.usesHostTun(),routing,dns,geo,combined,!systemLockdown(),operatorDns,hybrid);
        if(!c.engine.usesHostTun()&&routing.mode!=RoutingSettings.Mode.GLOBAL){
            final String dnsSummary=DnsManager.singPolicySummary(liveConfig)+(automaticDns?" · DNS автоматически по доменным маршрутам":"");
            android.util.Log.i("IglaConnect",dnsSummary);
            if(!stopping)app.main.post(()->{if(!stopping&&sessionGeneration==token)app.error(dnsSummary);});
        }
        if(combined&&!hybrid){
            liveConfig=byeUdp.applyCombined(liveConfig,c.engine.usesHostTun());
            effectiveTransportNotice+=" · UDP: "+(connection.allowUdp?byeUdp.label:"Блокировать (общие настройки)");
        }
        liveConfig=ConnectionSettings.compile(liveConfig,c.engine.usesHostTun(),connection);
        if(combined||routing.custom() || dns.enabled) {
            activeSpeedProxy=new XrayScanProxy(this);
            liveConfig=activeSpeedProxy.configureLive(liveConfig,c.engine.usesHostTun());
        }
        shareUpstream=new ShareUpstream();
        liveConfig=shareUpstream.configure(liveConfig,c.engine.usesHostTun());
        // No production activation path. Even an injected intent cannot enable it.
        if(BuildConfig.QA_WIREGUARD&&BuildConfig.QA_PROXY_FIXTURE){
            WireguardExperiment experiment=app.qaWireguard;
            if(experiment!=null){
                if(c.engine.usesHostTun())throw new IOException("WireGuard QA is sing-box only");
                liveConfig=experiment.compile(liveConfig);
            }
        }
        liveConfig=CallLogDiagnostics.configure(this,liveConfig,c.engine.usesHostTun());
        String beforeTun=combined?combinedHop.liveDiagnostic():"";
        if(combined)combinedHop.requireUnderlyingNetwork(coreUnderlyingNetwork());
        int fd=c.engine.usesHostTun()?hostTun(combined):-1;
        String afterHostTun=combined&&c.engine.usesHostTun()?combinedHop.liveDiagnostic():"TUN created by core";
        DnsDiagnostics.Snapshot dnsSnapshot=DnsDiagnostics.capture(liveConfig,c.engine.usesHostTun(),dns);
        app.lastDnsAttempt=dnsSnapshot;
        core.start(liveConfig,fd);
        if(stopping || !core.isRunning()) throw new IOException("cancelled or core not running");
        app.liveDnsSnapshot=dnsSnapshot;
        if(connectionByeDpiUdp!=null){connectionByeDpiUdp.requireUnderlyingNetwork(coreUnderlyingNetwork());watchIndependentUdp(token);}
        watchRuleHops(token);
        String traffic;
        if(hybrid){
            // Verify the authenticated VPN independently of the local ByeDPI hop.
            Checks.Result verifiedProxy=activeSpeedProxy.quickVerify(()->stopping,SCAN_PING_BUDGET_MS);
            requireVerified(verifiedProxy,"Гибрид · VPN");
            if(tun==null)throw new IOException("Гибрид: TUN не установлен");
            routedRequest(()->new TunTraffic(this,()->stopping).awaitVpn());
            if(combined)combinedHop.requireUnderlyingNetwork(coreUnderlyingNetwork());
            traffic="Правила установлены · VPN проверен"+(combined?" · локальный ByeDPI проверен до TUN":"");
            if(hybridLocalUdp){
                try{
                    long ms=routedRequest(()->ByeDpiStandalone.verifyRoutedUdp(this,()->stopping||Thread.currentThread().isInterrupted()),12000L);
                    traffic+=" · UDP STUN через TUN "+ms+" мс (маршрут не определён)";
                }catch(Exception e){
                    if(stopping||!core.isRunning()||(combinedHop!=null&&!combinedHop.isHopRunning())||(connectionByeDpiUdp!=null&&!connectionByeDpiUdp.isHopRunning()))throw new IOException("Гибрид: сеанс остановлен",e);
                    traffic+=" · UDP STUN не подтверждён";
                }
            }
            traffic+=" · маршруты отдельно не проверены";
        }else if(combined){
            // A local proxy success is not evidence that Android user traffic
            // can traverse TUN. Keep the proxy as a differential diagnostic.
            Checks.Result tunResult=verifyCombinedTraffic(state,engine,combinedHop,beforeTun,afterHostTun);
            if(routing.custom()||dns.enabled){
                Checks.Result live=activeSpeedProxy.quickVerify(()->stopping,SCAN_PING_BUDGET_MS);
                requireVerified(live,"VPN + ByeDPI · проверка выбранного прокси");
            }
            if(!combinedHop.isHopRunning())throw new IOException("ByeDPI: локальный прокси остановлен");
            traffic="TUN подтверждён"+(routing.custom()?" · по правилам":"");
            final String evidence="Диагностика задержки · "+engine+" · предварительный HTTPS "+preflightMs+" мс · TUN HTTPS "+tunResult.ms+" мс (отображается предварительный HTTPS)";
            android.util.Log.i("IglaConnect",evidence);
        }else if(routing.custom() || dns.enabled) {
            // A direct-routed public test URL must never count as VPN verification.
            Checks.Result live=activeSpeedProxy.quickVerify(()->stopping,SCAN_PING_BUDGET_MS);
            requireVerified(live,"Проверка выбранного прокси");
            if(tun==null) throw new IOException("TUN не установлен");
            routedRequest(()->new TunTraffic(this,()->stopping).awaitVpn());
            traffic="Правила активны · прокси подтверждён";
        }else traffic=verifyTraffic(state);
        if(stopping || !core.isRunning()) throw new IOException("cancelled");
        android.util.Log.i("IglaConnect","OUTBOUND_VERIFIED engine="+engine);
        android.util.Log.i("IglaConnect","TUN_VERIFICATION_COMPLETE engine="+engine);
        android.util.Log.i("IglaConnect",engine+" CONNECT_TIMING total_ms="+
                (android.os.SystemClock.elapsedRealtime()-startedAt));
        return new Verified(c,preflight,traffic,effectiveTransportNotice);
    }

    private Checks.Result verifyCombinedTraffic(State state,String engine,ByeDpiScanner hop,String beforeTun,String afterHostTun)throws Exception{
        stage(state,"VPN + ByeDPI · проверка HTTPS через TUN…");
        TunTraffic tester=new TunTraffic(this,()->stopping||Thread.currentThread().isInterrupted());
        String before=hop.liveDiagnostic();
        ConnectionLatencyStats.Snapshot ipcBefore=hop.latencySnapshot();
        Checks.Result result;
        try{result=routedRequest(tester::verify,35000);}
        catch(Exception failure){
            if(stopping)throw failure;
            result=new Checks.Result(-1,safeReason(failure),false);
        }
        if(result.ms>=0){
            String evidence="Диагностика задержки · VPN + ByeDPI · "+engine+"\n"+hop.strategyDiagnostic()+"\n"+tester.probeTrace()+hop.latencySnapshot().since(ipcBefore);
            android.util.Log.i("IglaConnect",evidence);
            return result;
        }
        if(stopping)throw new IOException("cancelled");
        String coreDiagnostic=core.connectionDiagnostic();
        String after=hop.liveDiagnostic();
        stage(state,"VPN + ByeDPI · диагностика локального прокси…");
        String proxyResult;
        try{
            Checks.Result live=activeSpeedProxy.quickVerify(()->stopping,8000);
            proxyResult=(live.ms>=0?"PASS · "+live.ms+" мс":"FAIL · "+live.errors)+"\n"+activeSpeedProxy.preflightTrace();
        }catch(Exception failure){proxyResult="FAIL · "+safeReason(failure);}
        String diagnostic="VPN + ByeDPI · "+engine+" · preflight PASS / TUN FAIL"
            +"\nTUN HTTPS: "+result.errors+"\n"+tester.probeTrace()
            +"\nByeDPI до создания TUN: "+beforeTun+"\nByeDPI после создания host TUN: "+afterHostTun
            +"\nByeDPI после запуска ядра, до HTTPS: "+before+"\nByeDPI после HTTPS: "+after
            +"\nПрокси при активном TUN: "+proxyResult+"\n"+coreDiagnostic;
        android.util.Log.w("IglaConnect",diagnostic);
        if(!stopping)app.main.post(()->app.error(diagnostic));
        if(ScanPolicy.tunDnsFailure(result.errors)&&proxyResult.startsWith("PASS"))
            throw new ConnectionFailure(ScanPolicy.TUN_DNS_ERROR,false);
        return requireVerified(new Checks.Result(-1,result.errors+"\n"+coreDiagnostic,result.valid),"VPN + ByeDPI · TUN не пропускает HTTPS");
    }

    private Verified attemptLegacy(EngineManager.Candidate c, Profile p, State state, boolean checkOnly) throws Exception {
        if(stopping || cleanupFailed || prepare(this)!=null) throw new IOException("VPN permission revoked");
        activeAdapter=c.engine;
        String engine=c.engine.name();
        long startedAt=android.os.SystemClock.elapsedRealtime();
        stage(state,"Проверка · "+engine);
        // When changing from libbox, Xray needs its excluded host UID before
        // opening outbound sockets. Keep old TUN until the replacement exists.
        if(c.engine.usesHostTun() && tun!=null && !tunHost) hostTun();
        if(tun==null || (tunHost && !BuildConfig.SINGLE_APK_TUN)) awaitOrdinary();
        long networkReady=android.os.SystemClock.elapsedRealtime();
        Checks.Result checked=null;
        boolean protectedXray=BuildConfig.SINGLE_APK_TUN && c.engine.usesHostTun();
        if(c.engine.supportsProbe() && checkOnly && !protectedXray)
            checked=app.engines.probeWithTrust(c.engine,p,()->stopping);
        if(protectedXray && checkOnly) {
            // Do not invoke the static native probe without a registered socket
            // protector. Reuse the old standalone authenticated outbound check.
            if(tun!=null) throw new IOException("check requires ordinary network");
            try(XrayScanProxy checkProxy=new XrayScanProxy(this)) {
                core=c.engine.open(this,()->{},code->{});
                core.startProxyScan(checkProxy.configureStandalone(c.config,true));
                if(!core.isRunning()) throw new IOException("core not running");
                checked=checkProxy.quickVerify(()->stopping,SCAN_PING_BUDGET_MS);
                if(checked.ms<0) checked=new Checks.Result(-1,checked.errors+"\n"+core.connectionDiagnostic(),checked.valid);
                requireVerified(checked,"Исходящее соединение Xray");
                return new Verified(c,checked,"");
            } finally { disposeCore(); }
        }
        if(!c.engine.supportsProbe() || !checkOnly) {
            long token=++sessionGeneration;
            core=c.engine.open(this,()->{
                if(!restarting && !stopping && sessionGeneration==token) app.main.post(()->{
                    if(!restarting && !stopping && sessionGeneration==token) engineStopped(engine);
                });
            },code->app.main.post(()->{if(sessionGeneration==token) app.error(engine+" · код "+code);}));
        }
        // For a real one-APK connection, use the actual system TUN as the
        // authority, not a separate libbox preflight service or routed pipe.
        // Check-only and legacy variants retain the previous path.
        if(!c.engine.supportsProbe() && (checkOnly || !BuildConfig.SINGLE_APK_TUN))
            checked=sessionPreflight(c.config);
        if(checked!=null) requireVerified(checked,"Предварительная проверка "+engine);
        if(checkOnly) return new Verified(c,checked,"");
        if(stopping) throw new IOException("cancelled");
        stage(state,"Запуск "+engine);
        int fd=c.engine.usesHostTun()?hostTun():-1;
        XrayScanProxy proxy=c.engine.usesHostTun()?new XrayScanProxy(this):null;
        String sessionConfig=proxy==null?c.config:proxy.configure(c.config);
        activeSpeedProxy=proxy;
        core.start(sessionConfig,fd);
        if(!core.isRunning()) throw new IOException("core not running");
        long coreReady=android.os.SystemClock.elapsedRealtime();
        stage(state,"HTTPS · "+engine);
        Checks.Result result;
        // Preserve the pre-merge Xray outbound verification. The speed/TUN
        // migration must not change the first connection gate to system DNS.
        if(proxy!=null) {
            stage(state,"Исходящее HTTPS · "+engine);
            result=proxy.quickVerify(()->stopping,SCAN_PING_BUDGET_MS);
            if(result.ms<0 && !stopping && !BuildConfig.QA_PROXY_FIXTURE) {
                stage(state,"Повторная HTTPS-проверка · "+engine);
                result=core.verify(()->stopping);
            }
        } else if(BuildConfig.SINGLE_APK_TUN) {
            // libbox owns its own TUN; its app-UID request must be routed.
            result=new TunTraffic(this,()->stopping).verify();
        } else result=core.verify(()->stopping);
        if(result.ms<0 && !core.connectionDiagnostic().isEmpty()) {
            android.util.Log.i("IglaConnect",core.connectionDiagnostic());
            result=new Checks.Result(-1,result.errors+"\n"+core.connectionDiagnostic(),result.valid);
        }
        requireVerified(result,"Исходящее соединение / HTTPS "+engine);
        android.util.Log.i("IglaConnect","OUTBOUND_VERIFIED engine="+engine);
        long httpsReady=android.os.SystemClock.elapsedRealtime();
        String traffic;
        if(BuildConfig.SINGLE_APK_TUN && proxy==null) traffic="TUN подтверждён";
        else traffic=verifyTraffic(state);
        android.util.Log.i("IglaConnect","TUN_VERIFICATION_COMPLETE engine="+engine);
        if(stopping || !core.isRunning()) throw new IOException("cancelled");
        long ready=android.os.SystemClock.elapsedRealtime();
        android.util.Log.i("IglaConnect",engine+" CONNECT_TIMING network_ms="+(networkReady-startedAt)
                +" core_setup_ms="+(coreReady-networkReady)+" https_ms="+(httpsReady-coreReady)
                +" tun_verify_ms="+(ready-httpsReady)+" total_ms="+(ready-startedAt));
        return new Verified(c,result,traffic);
    }

    private Verified connectCandidates(Profile p,State state,boolean checkOnly) throws Exception {
        return connectCandidates(p,state,checkOnly,app.engines.mode());
    }
    private long measureTcp(Profile p,EngineManager.Candidate candidate){
        if(ChainSettings.udpExit(p)||candidate==null||stopping)return -1;
        try{
            android.net.Network network=coreUnderlyingNetwork();
            long ms=TcpPing.measure(network,ChainSettings.byeDpiEndpoint(candidate.config,candidate.engine.usesHostTun()),
                getSharedPreferences("latency",MODE_PRIVATE).getInt("tcp_timeout_ms",TcpPing.DEFAULT_TIMEOUT_MS));
            return !stopping&&network.equals(coreUnderlyingNetwork())?ms:-1;
        }catch(Exception ignored){return -1;}
    }
    private void publishTcp(Profile p,long ms){
        if(!stopping)app.main.post(()->{if(!stopping&&app.profiles.contains(p)){app.recordTcp(p,ms);app.refresh();}});
    }

    private Verified connectCandidates(Profile p,State state,boolean checkOnly,String mode) throws Exception {
        StringBuilder failures=new StringBuilder();
        boolean networkOnly=true, certRejected=false;
        if(!checkOnly&&BuildConfig.SINGLE_APK_TUN)loadServerTransport(p);
        if(!checkOnly&&routing.hasAppRules()&&android.os.Build.VERSION.SDK_INT<29)throw new IOException("Правила приложений требуют Android 10+");
        EngineManager.ScanSelection selection=app.engines.connectSelection(p,mode,checkOnly?scanUseVpnTransport?scanTransportFields:new TransportFields():liveTransportFields);
        if(!chain.enabled&&(checkOnly?"off".equals(scanRelayMode):!wantsRelayHop()))publishTcp(p,measureTcp(p,selection.candidates.isEmpty()?null:selection.candidates.get(0)));
        // Prefer eligible engines. If any eligible engine exists, an actual
        // ByeDPI failure must not silently downgrade to ordinary VPN.
        boolean requireByeDpi=(checkOnly?scanByeDpi:wantsByeDpiHop())&&!ChainSettings.udpExit(p)&&!chain.enabled&&selection.candidates.stream().anyMatch(c->
            routing.supports(c.engine.usesHostTun())&&dns.supports(c.engine.usesHostTun())&&ConnectionMode.compatible(c));
        for(EngineManager.Candidate c:selection.candidates) {
            if(requireByeDpi&&!ConnectionMode.compatible(c))continue;
            if(!checkOnly&&!routing.supports(c.engine.usesHostTun())) {
                if(failures.length()>0)failures.append("\n");
                failures.append(c.engine.name()+" · "+(routing.hasAppRules()&&c.engine.usesHostTun()&&!XrayAppRouting.available()?XrayAppRouting.UNSUPPORTED:"Стратегия DomainStrategy не поддерживается"));
                networkOnly=false;continue;
            }
            if(!dns.supports(c.engine.usesHostTun())) {
                if(failures.length()>0)failures.append("\n");
                failures.append(c.engine.name()+" · DNS: DoT/FakeDNS не поддерживается");
                networkOnly=false;continue;
            }
            if(stopping) throw new IOException("cancelled");
            if(cleanupFailed || prepare(this)!=null) throw new IOException("VPN permission revoked or engine cleanup failed");
            connectCertRejected=false;
            try { return attempt(c,p,state,checkOnly); }
            catch(Exception | LinkageError e) {
                closeRelayHop();closeByeDpiHop();
                if(stopping) throw new IOException("cancelled");
                certRejected|=connectCertRejected&&eligibleHy2(p)&&(checkOnly||!chain.enabled);
                String reason=c.engine.name()+" · "+(requireByeDpi?byeDpiError(e):safeReason(e));
                String hy2Notice=app.engines.hy2Notice(p);
                if(!hy2Notice.isEmpty())reason+="\n"+hy2Notice;
                if(failures.length()>0) failures.append("\n");
                failures.append(reason);
                networkOnly &= noConnection(e);
                android.util.Log.w("IglaConnect","candidate failed: "+reason);
                if(BuildConfig.SINGLE_APK_TUN) closeScanSession(); else disposeCore();
            }
        }
        if(failures.length()==0) throw new ConnectionFailure("Нет совместимого ядра · выбран режим "+mode
            +(selection.diagnostic.isEmpty()?"":" · "+selection.diagnostic),false);
        throw new ConnectionFailure(failures.toString(),networkOnly,certRejected?p:null);
    }

    private void cancelHealth() {
        healthEpoch++;
        healthFailures=0;
        app.main.removeCallbacks(healthTimer);
        android.net.ConnectivityManager.NetworkCallback callback=recoveryNetworkCallback;
        recoveryNetworkCallback=null;
        if(callback!=null)try{
            getSystemService(android.net.ConnectivityManager.class).unregisterNetworkCallback(callback);
        }catch(IllegalArgumentException ignored){}
    }
    private void watchUnderlyingLoss(){
        if(!recovery.enabled||!recovery.monitorHandover||stopping||app.state!=State.ACTIVE||ordinaryNetwork==null)return;
        final long session=sessionGeneration,epoch=healthEpoch;
        final android.net.Network expected=ordinaryNetwork;
        android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
        android.net.ConnectivityManager.NetworkCallback callback=new android.net.ConnectivityManager.NetworkCallback(){
            @Override public void onLost(android.net.Network network){
                if(recoveryNetworkCallback!=this||healthEpoch!=epoch||!RecoveryPolicy.lostCurrent(
                    recovery.enabled&&recovery.monitorHandover,app.state==State.ACTIVE,stopping,session,sessionGeneration,expected,network))return;
                android.util.Log.i("IglaConnect","RECOVERY_UNDERLYING_LOST");
                beginRecovery("Исходная сеть недоступна");
            }
        };
        recoveryNetworkCallback=callback;
        try{
            cm.registerNetworkCallback(new android.net.NetworkRequest.Builder()
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(),callback,app.main);
            android.util.Log.i("IglaConnect","RECOVERY_NETWORK_WATCH_READY");
            android.net.NetworkCapabilities caps=cm.getNetworkCapabilities(expected);
            if(caps==null||!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)||
                !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
                app.main.post(()->callback.onLost(expected));
        }catch(RuntimeException e){
            recoveryNetworkCallback=null;android.util.Log.w("IglaConnect","RECOVERY_NETWORK_WATCH_UNAVAILABLE "+e.getClass().getSimpleName());
        }
    }
    private boolean combinedHealth(){return connectionByeDpi!=null&&!app.byeDpiMode;}
    private static final String COMBINED_HEALTH_WARNING="VPN + ByeDPI · трафик не подтверждён";
    private void scheduleHealth() {
        app.main.removeCallbacks(healthTimer);
        if((recovery.enabled||combinedHealth())&&!stopping&&app.state==State.ACTIVE){
            android.os.PowerManager power=getSystemService(android.os.PowerManager.class);
            long delay=RecoveryPolicy.healthDelayMs(recovery.healthSeconds,power!=null&&power.isPowerSaveMode(),power==null||power.isInteractive());
            app.main.postDelayed(healthTimer,delay);
        }
    }
    private void checkHealth() {
        if(stopping||(!recovery.enabled&&!combinedHealth())||app.state!=State.ACTIVE)return;
        if(measuringSpeed){scheduleHealth();return;}
        final long epoch=healthEpoch;
        final long session=sessionGeneration;
        worker.execute(()->{
            boolean ok=false;
            try {
                if(!stopping&&healthEpoch==epoch&&sessionGeneration==session&&core!=null&&core.isRunning()){
                    XrayScanProxy proxy=activeSpeedProxy;
                    boolean combined=connectionByeDpi!=null&&!app.byeDpiMode;
                    java.util.function.BooleanSupplier cancelled=()->stopping||healthEpoch!=epoch||sessionGeneration!=session||Thread.currentThread().isInterrupted();
                    Checks.Result result=!combined&&(routing.custom()||dns.enabled)&&proxy!=null
                        ?proxy.quickVerify(cancelled,SCAN_PING_BUDGET_MS)
                        :routedRequest(()->new TunTraffic(this,cancelled).verify(),combined?35000:SCAN_PING_BUDGET_MS);
                    ok=result.ms>=0;
                    if(combined&&ok&&(routing.custom()||dns.enabled)&&proxy!=null)
                        ok=proxy.quickVerify(cancelled,SCAN_PING_BUDGET_MS).ms>=0;
                }
            }catch(Exception|LinkageError ignored){}
            final boolean healthy=ok;
            app.main.post(()->{
                if(stopping||healthEpoch!=epoch||sessionGeneration!=session||app.state!=State.ACTIVE)return;
                healthFailures=healthy?0:healthFailures+1;
                if(healthy&&COMBINED_HEALTH_WARNING.equals(app.report)){
                    app.report="";app.refresh();
                }
                if(healthFailures>=2&&recovery.enabled){
                    android.util.Log.i("IglaConnect","RECOVERY_HEALTH_FAILED count="+healthFailures);
                    beginRecovery("Две ошибки HTTPS");
                }else{
                    // Recovery stays opt-in. A still-established VPN must not
                    // be silently disconnected or display an old speed sample.
                    if(combinedHealth()&&healthFailures>=2){
                        app.connectedSpeeds.remove(app.active);
                        app.report=COMBINED_HEALTH_WARNING;
                        if(healthFailures==2)app.error(COMBINED_HEALTH_WARNING+" · две ошибки HTTPS через TUN");
                        app.refresh();
                    }
                    scheduleHealth();
                }
            });
        });
    }
    private void engineStopped(String engine) {
        if(recovery.enabled&&app.state==State.ACTIVE)beginRecovery("Ядро "+engine+" остановлено");
        else stopTunnel("Ядро "+engine+" остановлено");
    }
    private void beginRecovery(String reason) {
        if(stopping||recovering||app.state!=State.ACTIVE)return;
        int previous=app.active;
        java.util.List<Profile> profiles=new java.util.ArrayList<>(app.profiles);
        java.util.List<Integer> attempts=recovery.attempts(profiles,previous);
        if(attempts.isEmpty()){stopTunnel(reason);return;}
        SubscriptionRelay oldRelay=connectionRelay;
        recoveryRelayLast=oldRelay!=null&&RelaySettings.AUTO.equals(activeRelayMode())?oldRelay.settings.mode:"";
        recovering=true;
        stopSharing();cancelHealth();cancelSpeed();
        XrayScanProxy pending=activeSpeedProxy;if(pending!=null)pending.cancel();
        java.util.concurrent.FutureTask<?> routed=activeRoutedRequest;if(routed!=null)routed.cancel(true);
        getSystemService(NotificationManager.class).notify(NOTIFICATION,notification("Восстановление VPN…"));
        app.error(reason);
        app.active=-1;app.activeEngine="";app.activeHostTun=false;
        app.update(State.SWITCHING,"Восстановление VPN…");
        worker.execute(()->recoverTunnel(profiles,attempts));
    }
    private void recoverTunnel(java.util.List<Profile> profiles,java.util.List<Integer> attempts) {
        restarting=true;
        try {
            closeScanSession();
            stage(State.SWITCHING,"Ожидание сети · до 30 секунд");
            awaitOrdinary(30000);
            int failed=0;
            for(int index:attempts) {
                if(stopping)return;
                if(cleanupFailed||prepare(this)!=null)throw new IOException("VPN permission revoked or engine cleanup failed");
                stage(State.SWITCHING,"Восстановление · сервер #"+(index+1));
                try {
                    Profile profile=profiles.get(index);
                    if(!NodeType.vpn(profile))continue;
                    if(profile.isAwg())continue; // native AWG is currently manual selection only
                    Verified verified=connectCandidates(profile,State.SWITCHING,false);
                    if(stopping)return;
                    current=verified.candidate;
                    app.main.post(()->{
                        if(obsoleteConnectionResult())return;
                        app.select(index);
                        recovering=false;
                        onVerified(index,profile,verified);
                        android.util.Log.i("IglaConnect","RECOVERY_VERIFIED engine="+verified.candidate.engine.name());
                    });
                    return;
                } catch(Exception|LinkageError failure) {
                    if(stopping)return;
                    android.util.Log.w("IglaConnect","recovery candidate failed: "+safeReason(failure));
                    closeScanSession();
                }
                failed++;
                if(failed<attempts.size()){
                    long delay=RecoveryPolicy.backoffMs(failed);
                    android.util.Log.i("IglaConnect","RECOVERY_BACKOFF ms="+delay);
                    for(long wait=0;wait<delay&&!stopping;wait+=100)Thread.sleep(100);
                }
            }
            if(!stopping)app.main.post(()->stopTunnel("Не удалось восстановить VPN"));
        }catch(Exception|LinkageError failure){
            if(!stopping)app.main.post(()->stopTunnel("Восстановление VPN · "+safeReason(failure)));
        }finally{recoveryRelayLast="";restarting=false;}
    }
    private void connectBalanced(java.util.List<Profile> profiles,java.util.List<Integer> plan) {
        restarting=true;
        try {
            int tried=0;
            for(int index:plan) {
                if(stopping)return;
                if(cleanupFailed||prepare(this)!=null)throw new IOException("VPN permission revoked or engine cleanup failed");
                stage(State.STARTING,"Автовыбор · "+(++tried)+"/"+plan.size()+" · сервер #"+(index+1));
                android.util.Log.i("IglaConnect","BALANCE_TRY index="+index);
                try {
                    Profile profile=profiles.get(index);
                    if(!NodeType.vpn(profile))continue;
                    Verified verified=connectCandidates(profile,State.STARTING,false);
                    if(stopping)return;
                    current=verified.candidate;
                    app.main.post(()->{
                        if(obsoleteConnectionResult())return;
                        app.select(index);
                        onVerified(index,profile,verified);
                        android.util.Log.i("IglaConnect","BALANCE_VERIFIED index="+index+" engine="+verified.candidate.engine.name());
                    });
                    return;
                }catch(Exception|LinkageError failure){
                    if(stopping)return;
                    android.util.Log.w("IglaConnect","balance candidate failed: "+safeReason(failure));
                    closeScanSession();
                }
            }
            if(!stopping)app.main.post(()->stopTunnel("Автовыбор: нет доступных серверов"));
        }catch(Exception|LinkageError failure){
            if(!stopping)app.main.post(()->stopTunnel("Автовыбор · "+safeReason(failure)));
        }finally{restarting=false;}
    }

    private void startTunnel(int index,Profile profile,boolean checkOnly) {
        startTunnel(index,profile,checkOnly,false);
    }
    private void startTunnel(int index,Profile profile,boolean checkOnly,boolean manualHandoff) {
        restarting=true;
        try {
            Verified verified;
            int connectedIndex=index;
            Profile connectedProfile=profile;
            try {verified=connectCandidates(profile,State.STARTING,checkOnly);}
            catch(Exception | LinkageError primaryFailure) {
                int backup=checkOnly||manualHandoff?-1:recovery.backupIndex(app.profiles,index);
                if(backup<0||!NodeType.vpn(app.profiles.get(backup))||stopping||cleanupFailed||prepare(this)!=null
                    ||(!systemBootstrap&&!app.systemAlwaysOn&&primaryFailure instanceof ConnectionFailure&&((ConnectionFailure)primaryFailure).certProfile!=null))throw primaryFailure;
                closeScanSession();
                stage(State.STARTING,"Основной сервер недоступен · проверка резерва");
                connectedProfile=app.profiles.get(backup);
                verified=connectCandidates(connectedProfile,State.STARTING,false);
                connectedIndex=backup;
            }
            if(stopping) return;
            final Verified confirmed=verified;
            final int confirmedIndex=connectedIndex;
            final Profile confirmedProfile=connectedProfile;
            if(checkOnly) {
                app.main.post(()->{
                    if(obsoleteConnectionResult()) return;
                    app.recordHttps(index,confirmed.result.ms);
                    app.recordConnectionError(profile,"");
                    stopTunnel(null,"Сервер доступен · "+confirmed.candidate.engine.name()+" · "+confirmed.result.ms+" мс");
                });
                return;
            }
            current=confirmed.candidate;
            app.main.post(()->{
                if(obsoleteConnectionResult())return;
                if(confirmedIndex!=index){
                    app.select(confirmedIndex);
                    android.util.Log.i("IglaConnect","BACKUP_VERIFIED engine="+confirmed.candidate.engine.name());
                }
                onVerified(confirmedIndex,confirmedProfile,confirmed);
            });
        } catch(Exception | LinkageError e) {
            if(!stopping) {
                String reason=(checkOnly?"Проверка · ":"")+safeReason(e);
                boolean unavailable=noConnection(e);
                app.main.post(()->{
                    if(obsoleteConnectionResult()) return;
                    long delay=AlwaysOnPolicy.bootstrapRetryMs(bootstrapFailures+1,systemBootstrap&&!checkOnly,prepare(this)==null,!cleanupFailed,unavailable);
                    if(delay>=0){
                        bootstrapFailures++;
                        android.util.Log.i("IglaConnect","ALWAYS_ON_BOOTSTRAP_RETRY attempt="+bootstrapFailures+" delay_ms="+delay);
                        app.update(State.STARTING,"Always-on · повторная проверка соединения");
                        getSystemService(NotificationManager.class).notify(NOTIFICATION,notification(app.detail));
                        app.main.postDelayed(()->{
                            if(obsoleteConnectionResult()||!systemBootstrap)return;
                            if(prepare(this)!=null){stopTunnel("Система отозвала разрешение VPN");return;}
                            // Reuse only the original authorized profile and the full verification pipeline.
                            worker.execute(()->startTunnel(index,profile,false));
                        },delay);
                        return;
                    }
                    if(!checkOnly&&!systemBootstrap&&!app.systemAlwaysOn&&!cleanupFailed&&e instanceof ConnectionFailure){
                        Profile rejected=((ConnectionFailure)e).certProfile;
                        if(app.hy2OfferEligible(rejected)){
                            app.hy2ConnectOffer=rejected;
                            stopTunnel("HY2 · ошибка проверки сертификата TLS","HY2 · требуется решение о сертификате");return;
                        }
                    }
                    app.recordConnectionError(profile,reason.contains(ScanPolicy.TUN_DNS_ERROR)?ScanPolicy.TUN_DNS_ERROR:
                        reason.contains(ByeDpiPresets.MISSING_SNI)?ByeDpiPresets.MISSING_SNI:
                        unavailable?"Нет соединения":"Ошибка подключения");
                    if(unavailable) {
                        app.recordHttps(index,-1L);
                        stopTunnel("Нет подключения","Нет подключения");
                    } else stopTunnel(reason);
                });
            }
        } finally { restarting=false; }
    }

    private void switchTunnel(int next,int previous,Profile target,String requestedMode) {
        if(stopping) return;
        restarting=true;
        try {
            if(BuildConfig.SINGLE_APK_TUN) {
                app.main.post(()->{
                    if(!obsoleteConnectionResult() && app.state==State.SWITCHING) {
                        app.active=-1; app.activeEngine=""; app.activeHostTun=false; app.refresh();
                    }
                });
                closeScanSession();
            } else disposeCore();
            // A manual switch is not recovery. Do not reconnect to the prior server
            // or a backup when the requested connection fails.
            Verified verified=connectCandidates(target,State.SWITCHING,false,
                    requestedMode==null?app.engines.mode():requestedMode);
            current=verified.candidate;
            app.main.post(()->{
                if(obsoleteConnectionResult())return;
                if(requestedMode!=null)app.engines.mode(requestedMode);
                onVerified(next,target,verified);
            });
        } catch(Exception | LinkageError e) {
            if(stopping) return;
            String reason=safeReason(e);
            boolean unavailable=noConnection(e);
            android.util.Log.w("IglaConnect","switch failed: "+reason);
            app.main.post(()->{
                if(obsoleteConnectionResult())return;
                if(requestedMode!=null)app.engines.mode(requestedMode);
                app.recordConnectionError(target,unavailable?"Нет соединения":"Ошибка подключения");
                if(unavailable)app.recordHttps(next,-1L);
                stopTunnel("Переключение · "+reason,"Нет подключения · "+reason);
            });
        } finally { restarting=false; }
    }

    private void invalidateAttached(){
        app.attachedSession=null;gatewayVerifiedProfile=null;gatewayVerifiedEngine=null;
        GatewayAttachedSession.lastCaptureStatus="NO_VERIFIED_SESSION";
        if(GatewaySharingService.attachedActive&&GatewaySharingService.busy)app.main.post(()->{
            if(GatewaySharingService.attachedActive&&GatewaySharingService.busy)try{startService(new Intent(this,GatewaySharingService.class).setAction(GatewaySharingService.STOP));}catch(RuntimeException e){app.error("Gateway: требуется восстановление сети");}
        });
    }
    private void refreshGatewayAttachment(){
        if(!started||stopping||restarting||app.state!=State.ACTIVE||GatewaySharingService.busy)return;
        GatewayAttachedSession old=app.attachedSession;
        if(old!=null&&old.valid(this))return;
        Profile profile=gatewayVerifiedProfile;String engine=gatewayVerifiedEngine;
        if(profile==null||engine==null)return;
        long token=sessionGeneration;
        GatewayAttachedSession next=GatewayAttachedSession.capture(this,profile,engine,ordinaryNetwork,shareUpstream,connection,systemLockdown());
        if(token==sessionGeneration&&!stopping&&!restarting&&app.state==State.ACTIVE&&profile==gatewayVerifiedProfile){
            app.attachedSession=next;
            app.refresh();
        }
    }
    private boolean obsoleteConnectionResult(){return stopping||app.pendingHandoffTarget!=null||app.state==State.STOPPING;}

    private void onVerified(int index,Profile profile,Verified verified) {
        if(obsoleteConnectionResult()) return;
        VpnEngine engine=verified.candidate.engine;
        app.active=index;
        app.connectedSpeeds.remove(index);
        app.activeEngine=engine.name();
        app.activeHostTun=engine.usesHostTun();
        app.actualConnectionMode=verified.transportNotice.contains("Гибрид: отдельные выходы")?ConnectionMode.HYBRID.label:
            verified.transportNotice.contains("Вход: ByeDPI")?ConnectionMode.COMBINED.label:ConnectionMode.VPN.label;
        gatewayVerifiedProfile=profile;gatewayVerifiedEngine=engine.name();
        app.attachedSession=GatewayAttachedSession.capture(this,profile,engine.name(),ordinaryNetwork,shareUpstream,connection,systemLockdown());
        if(app.attachedSession==null){final long token=sessionGeneration;for(long delay:new long[]{300,1000,2500,5000})app.main.postDelayed(()->{if(token==sessionGeneration)refreshGatewayAttachment();},delay);}
        app.engines.remember(profile,engine);
        if(!app.rememberAlwaysOnProfile(profile))app.error("Не удалось сохранить профиль Always-on");
        updateSystemPolicy();
        systemBootstrap=false;
        bootstrapFailures=0;
        setStickySystemSession(app.systemAlwaysOn);
        updateApi35UnbindGuard();
        if(app.systemAlwaysOn)android.util.Log.i("IglaConnect","ALWAYS_ON_VERIFIED engine="+engine.name()+" lockdown="+app.systemLockdown);
        app.recordHttps(index,verified.result.ms);
        app.recordConnectionError(profile,"");
        if(!verified.result.errors.isEmpty()) android.util.Log.i("IglaConnect","successful fallback "+engine.name()+" · "+verified.result.errors);
        getSystemService(NotificationManager.class).notify(NOTIFICATION,notification("VPN включён · "+engine.name()));
        app.subscriptionUpstream=shareUpstream==null||ordinaryNetwork==null?null:new ActiveSubscriptionProxy(shareUpstream,ordinaryNetwork);
        app.update(State.ACTIVE,"Подключено · "+engine.name()+" · "+verified.result.ms+" мс · "+verified.traffic+(chain.enabled?" · "+(chainEntries.size()+1)+" прокси":"")+(verified.transportNotice.isEmpty()?"":" · "+verified.transportNotice)+(countryNotice.isEmpty()?"":" · "+countryNotice));
        final ByeDpiScanner hop=connectionByeDpi;
        if(hop!=null){
            final long token=sessionGeneration;
            hop.watchHopExit(()->app.main.post(()->{
                if(stopping||sessionGeneration!=token||connectionByeDpi!=hop||app.state!=State.ACTIVE)return;
                if(recovery.enabled)beginRecovery("ByeDPI: локальный прокси остановлен");
                else stopTunnel("ByeDPI: локальный прокси остановлен");
            }));
        }
        if(chain.enabled)android.util.Log.i("IglaConnect","CHAIN_VERIFIED engine="+engine.name());
        if(new SettingsRepository(this).autoMeasureSpeed())beginSpeed(false);
        cancelHealth();
        watchUnderlyingLoss();
        scheduleHealth();
    }

    private void scheduleConnectionLatency(long token,EngineManager.Candidate candidate,ByeDpiScanner hop,int attempts){
        if(stopping||sessionGeneration!=token||app.state!=State.ACTIVE||BuildConfig.QA_PROXY_FIXTURE)return;
        if(measuringSpeed||app.speedChecking){
            if(attempts>0) app.main.postDelayed(()->scheduleConnectionLatency(token,candidate,hop,attempts-1),1000);
            return;
        }
        final boolean custom=routing.custom()||dns.enabled;
        Thread diagnostic=new Thread(()->{
            java.util.function.BooleanSupplier cancelled=()->stopping||sessionGeneration!=token||app.state!=State.ACTIVE;
            StringBuilder report=new StringBuilder("Активный VPN · диагностика задержки · "+candidate.engine.name()+" · "+(hop==null?"VPN":"VPN + ByeDPI"));
            try{
                if(cancelled.getAsBoolean())return;
                if(hop!=null){
                    ConnectionLatencyStats.Snapshot before=hop.latencySnapshot();
                    report.append("\n").append(hop.endpointDiagnostic(ChainSettings.byeDpiEndpoint(candidate.config,candidate.engine.usesHostTun()),coreUnderlyingNetwork(),true));
                    report.append("\n").append(hop.latencySnapshot().since(before));
                }
                if(cancelled.getAsBoolean())return;
                if(!custom)report.append("\nДва запроса через TUN (Gstatic):\n").append(new TunTraffic(this,cancelled).latencyPair());
                else report.append("\nПовторный TUN-запрос пропущен: пользовательские правила / DNS.");
            }catch(Exception|LinkageError failure){report.append("\nДиагностика: ").append(safeReason(failure));}
            if(!cancelled.getAsBoolean()){
                String evidence=report.toString();
                android.util.Log.i("IglaConnect",evidence);
                app.main.post(()->{if(!cancelled.getAsBoolean())app.error(evidence);});
            }
        },"igla-connection-latency");
        diagnostic.setDaemon(true);diagnostic.start();
    }

    private synchronized void startSharing(String label,int port,boolean udp){
        if(!BuildConfig.SINGLE_APK_TUN||!started||stopping||app.state!=State.ACTIVE||shareUpstream==null||tun==null||GatewaySharingService.attachedActive){
            android.util.Log.w("IglaShare","SHARE_START_REJECT state="+app.state+" started="+started+" stopping="+stopping+" inlet="+(shareUpstream!=null)+" tun="+(tun!=null));
            app.error("Раздача доступна только при активном VPN");app.refresh();return;
        }
        if(sharing!=null&&sharing.running())return;
        ShareLan selected=null;for(ShareLan n:ShareLan.list())if(n.label().equals(label))selected=n;
        if(selected==null){android.util.Log.w("IglaShare","SHARE_LAN_UNAVAILABLE");app.error("Выбранный LAN-интерфейс недоступен");app.refresh();return;}
        final android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
        final android.net.Network vpn=cm.getActiveNetwork();
        final long token=sessionGeneration;
        final ShareUpstream inlet=shareUpstream;
        java.util.function.BooleanSupplier valid=()->{
            android.net.NetworkCapabilities caps=vpn==null?null:cm.getNetworkCapabilities(vpn);
            return !stopping&&sessionGeneration==token&&shareUpstream==inlet&&tun!=null&&vpn!=null
                &&vpn.equals(cm.getActiveNetwork())&&caps!=null&&caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN);
        };
        try{
            final java.util.concurrent.atomic.AtomicReference<ShareGateway> ref=new java.util.concurrent.atomic.AtomicReference<>();
            ShareGateway g=new ShareGateway(selected,port,inlet,valid,this::protect,this::protect,udp,()->app.main.post(()->{
                if(sharing==ref.get()){sharing=null;app.shareGateway=null;app.refresh();}
            }));
            ref.set(g);sharing=g;app.shareGateway=g;g.start();app.refresh();
            android.util.Log.i("IglaShare","SHARE_LISTEN_READY port="+port+" session="+token);
        }catch(Exception e){android.util.Log.w("IglaShare","SHARE_START_FAILED type="+e.getClass().getSimpleName()+" port="+port+" vpn="+valid.getAsBoolean());app.error("Не удалось открыть раздачу · "+e.getClass().getSimpleName());app.refresh();}
    }
    private synchronized void stopSharing(){
        ShareGateway g=sharing;sharing=null;
        if(g!=null)g.close();
        if(app!=null)app.main.post(()->{if(app.shareGateway==g){app.shareGateway=null;app.refresh();}});
    }

    private void stopTunnel(String reason) { stopTunnel(reason, null); }

    private void stopTunnel(String reason, String successDetail) {
        if (stopping) return;
        final boolean localActive=app.state==State.ACTIVE&&app.byeDpiMode&&independentTun!=null;
        stopping = true;
        // An in-flight startup/probe is cancelled below. Native HEV and its
        // local SOCKS endpoint are disposed in order on the serial worker.
        cancelAwgWatch();
        if(!localActive){
            SubscriptionRelay relay=connectionRelay;if(relay!=null)relay.close();
            ByeDpiScanner hop=connectionByeDpi;if(hop!=null)hop.cancel();
            ByeDpiScanner udp=connectionByeDpiUdp;if(udp!=null)udp.cancel();
            ByeDpiRuleHops ruleHops=connectionRuleHops;if(ruleHops!=null)ruleHops.cancel();
        }
        invalidateAttached();
        setStickySystemSession(false);
        releaseApi35UnbindGuard();
        systemBootstrap=false;
        recovering=false;
        stopSharing();
        cancelHealth();
        cancelSpeed();
        XrayScanProxy scan=activeScanProxy;
        if(scan!=null) scan.cancel();
        XrayScanProxy connectedProbe=activeSpeedProxy;
        if(connectedProbe!=null) connectedProbe.cancel();
        java.util.concurrent.FutureTask<?> routed=activeRoutedRequest;
        if(routed!=null) routed.cancel(true);
        final long stopStarted=android.os.SystemClock.elapsedRealtime();
        if (reason != null) app.error(reason);
        app.update(State.STOPPING, app.pendingHandoffTarget!=null?"Отмена предыдущей операции · подключение выбранного сервера…":"Отключение…");
        worker.execute(() -> {
            try {
                disposeCore();
            } catch (Exception | LinkageError e) {
                final boolean local=app.byeDpiMode&&ConnectionMode.noVpnEnabled(this);
                app.main.post(() -> app.error(local?"noVPN · ошибка остановки HEV / SOCKS: "+e.getClass().getSimpleName():"Ошибка остановки " + app.engines.name()));
            } finally {
                core = null;
                if(localActive){
                    try{closeRelayHop();}catch(RuntimeException|LinkageError failure){
                        cleanupFailed=true;android.util.Log.e("IglaConnect","Local relay shutdown failed",failure);
                    }
                    try{closeByeDpiHop();}catch(RuntimeException|LinkageError failure){
                        cleanupFailed=true;android.util.Log.e("IglaConnect","Local ByeDPI shutdown failed",failure);
                    }
                }else{closeRelayHop();closeByeDpiHop();}
                try {
                    if (tun != null) tun.close();
                } catch (IOException e) {
                    cleanupFailed=true;
                    app.main.post(() -> app.error("Ошибка закрытия интерфейса VPN"));
                }
                tun = null;
                app.main.post(() -> {
                    String target=app.pendingHandoffTarget;
                    app.pendingHandoffTarget=null;
                    UdpRouteEvidence.Request udpRequest=udpRouteCheck;udpRouteCheck=null;
                    // The previous connection/scan, proxy and TUN have been closed on the same
                    // serial worker before any new engine can start.
                    boolean restart=restartMode;restartMode=false;app.modeRestartPending=false;
                    if(restart&&target==null&&!cleanupFailed&&prepare(this)==null&&!systemAlwaysOn()&&!systemLockdown()&&!GatewaySharingService.blocksVpn(this)){
                        scanning=false;scanNetwork="";scanOwner=null;ordinaryNetwork=null;
                        started=false;stopping=false;current=null;activeAdapter=null;bootstrapFailures=0;
                        if(udpRequest!=null)udpRequest.finish(false);
                        startModeAfterStop();return;
                    }
                    if(restart&&cleanupFailed)app.error("Не удалось безопасно остановить ядро для смены режима");
                    if(target!=null&&!cleanupFailed){
                        scanning=false;scanNetwork="";scanOwner=null;ordinaryNetwork=null;
                        started=false;stopping=false;
                        if(udpRequest!=null)udpRequest.finish(false);
                        launchHandoffTarget(target);
                        return;
                    }
                    if(target!=null)app.error("Не удалось безопасно остановить ядро для подключения");
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                    android.util.Log.i("IglaConnect","DISCONNECT_TIMING total_ms="+(android.os.SystemClock.elapsedRealtime()-stopStarted));
                    app.connectionFailed=!scanning&&(reason!=null||cleanupFailed||target!=null||restart);
                    app.update(State.IDLE, target!=null?"Не удалось безопасно отменить предыдущую операцию":successDetail != null ? successDetail : reason == null ? "VPN отключён" : reason);
                    if(udpRequest!=null)udpRequest.finish(!cleanupFailed&&target==null&&reason==null&&ScanNetwork.matches(udpRequest.fingerprint,ScanNetwork.current(this)));
                });
            }
        });
    }

    @Override public void onRevoke() {
        stopSharing();
        app.main.post(() -> {restartMode=false;app.pendingHandoffTarget=null;app.systemAlwaysOn=false;app.systemLockdown=false;stopTunnel("Система отозвала разрешение VPN");});
    }

    @Override public void onDestroy() {
        restartMode=false;app.pendingHandoffTarget=null;
        releaseApi35UnbindGuard();
        String switchError=app.pendingSwitchDispatchError;app.pendingSwitchDispatchError=null;
        stopTunnel(switchError,switchError==null?null:"Нет подключения · "+switchError);
        speedWorker.shutdownNow();
        super.onDestroy();
    }
}



