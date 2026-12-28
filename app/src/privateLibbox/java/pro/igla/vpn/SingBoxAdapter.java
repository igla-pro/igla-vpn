package pro.igla.vpn;

import android.net.VpnService;

import java.io.File;
import java.net.SocketTimeoutException;
import java.net.Socket;
import java.net.InetSocketAddress;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;

import org.json.JSONArray;
import org.json.JSONObject;

import go.Seq;
import io.nekohasekai.libbox.CommandServer;
import io.nekohasekai.libbox.CommandServerHandler;
import io.nekohasekai.libbox.Libbox;
import io.nekohasekai.libbox.HTTPClient;
import io.nekohasekai.libbox.HTTPRequest;
import io.nekohasekai.libbox.OverrideOptions;
import io.nekohasekai.libbox.SetupOptions;
import io.nekohasekai.libbox.SystemProxyStatus;

/** Private integration. The host serializes calls with the Xray lifecycle and owns VPN consent. */
final class SingBoxAdapter implements VpnEngine.Session, CommandServerHandler {
    private static boolean initialized;
    private final VpnService service;
    private final android.content.Context context;
    private final android.net.Network bootstrapNetwork;
    private final Runnable stopped;
    private SingBoxPlatform platform;
    private CommandServer server;
    private boolean running;
    private String endpointHost;
    private int endpointPort;
    private boolean preflight;
    private boolean expectsInterface;
    private final Set<String> diagnostic = new LinkedHashSet<>();

    SingBoxAdapter(VpnService service, Runnable stopped) {
        this.service = service;
        this.context=service.getApplicationContext();this.bootstrapNetwork=null;
        this.stopped = stopped;
    }

    SingBoxAdapter(android.content.Context context,android.net.Network network){
        this.service=null;this.context=context.getApplicationContext();
        this.bootstrapNetwork=java.util.Objects.requireNonNull(network);this.stopped=()->{};
    }
    private static synchronized void initialize(android.content.Context service) throws Exception {
        if (initialized) return;
        Seq.setContext(service.getApplicationContext());
        File base = directory(service.getNoBackupFilesDir(), "libbox");
        SetupOptions options = new SetupOptions();
        options.setBasePath(base.getAbsolutePath());
        options.setWorkingPath(directory(base, "work").getAbsolutePath());
        options.setTempPath(directory(service.getCacheDir(), "libbox").getAbsolutePath());
        options.setFixAndroidStack(true);
        options.setCommandServerListenPort(0);
        Libbox.setup(options);
        initialized = true;
    }

    private static File directory(File parent, String name) throws Exception {
        File result = new File(parent, name);
        if (!result.isDirectory() && !result.mkdirs()) throw new Exception("Cannot create libbox directory");
        return result;
    }

    @Override public void start(String config, int tunFd) throws Exception {
        if (tunFd != -1) throw new IllegalStateException("Invalid libbox TUN");
        startService(config, true);
    }

    @Override public void startProxyScan(String config) throws Exception { startService(config,false); }

    @Override public void startPreflight(String config) throws Exception {
        startService(PreflightConfig.singBox(config), false);
    }

    private void startService(String config, boolean expectTun) throws Exception {
        if (server != null) throw new IllegalStateException("Invalid libbox start");
        if(service==null&&expectTun)throw new SecurityException("Bootstrap TUN forbidden");
        if (service!=null&&VpnService.prepare(service) != null) throw new SecurityException("VPN permission unavailable");
        String stage = "инициализация";
        synchronized (diagnostic) { diagnostic.clear(); }
        try {
            initialize(context);
            stage = "проверка конфигурации";
            IglaApp app=(IglaApp)context;
            config=ParameterCompatibility.sanitizeSingBox(config,Libbox::checkConfig,
                message->app.main.post(()->app.error(message)));
            // Endpoint metadata is used only for the optional TCP diagnostic.
            // A serverless direct outbound has no server or server_port.
            stage = "чтение конечной точки";
            endpointHost=null;
            endpointPort=0;
            JSONObject root=new JSONObject(config);
            JSONArray outbounds=root.getJSONArray("outbounds");
            JSONObject primary=null;
            for(int i=0;i<outbounds.length();i++) {
                JSONObject outbound=outbounds.getJSONObject(i);
                if("proxy".equals(outbound.optString("tag"))) {primary=outbound;break;}
            }
            if(primary!=null) {
                if(!"direct".equals(primary.optString("type"))) {
                    endpointHost=primary.getString("server");
                    endpointPort=primary.optInt("server_port",0);
                }
            } else {
                JSONObject peer=root.getJSONArray("endpoints").getJSONObject(0).getJSONArray("peers").getJSONObject(0);
                endpointHost=peer.getString("address"); endpointPort=peer.getInt("port");
            }
            preflight = !expectTun;
            stage = "проверка конфигурации";
            if (platform == null) platform = service==null?new SingBoxPlatform(context,bootstrapNetwork):new SingBoxPlatform(service);
            platform.prepareStart(!expectTun);
            stage = "создание CommandServer";
            server = Libbox.newCommandServer(this, platform);
            server.start();
            stage = "запуск конфигурации";
            server.startOrReloadService(config, new OverrideOptions());
            expectsInterface = root.optJSONObject("route") != null && root.getJSONObject("route").optBoolean("auto_detect_interface");
            if (expectsInterface) {
                stage = "ожидание сетевого интерфейса";
                platform.awaitDefaultInterface();
            }
            if (platform.openedThisStart() != expectTun) throw new IllegalStateException("Unexpected libbox TUN state");
            running = true;
        } catch (Exception | LinkageError failure) {
            final String diagnosticMessage="sing-box · "+stage+" · "+ParameterCompatibility.failureDiagnostic(failure);
            IglaApp app=(IglaApp)context;
            app.main.post(()->app.error(diagnosticMessage));
            // QA uses synthetic endpoints only. Preserve precise native errors
            // there; production continues to redact potentially sensitive input.
            if(BuildConfig.QA_PROXY_FIXTURE) android.util.Log.w("IglaConnect","LIBBOX_START_ERROR "+stage+" · "+(BuildConfig.QA_WIREGUARD&&config.contains(WireguardExperiment.TAG)?failure.getClass().getSimpleName():failure.getMessage()));
            try {
                stop();
            } catch (Exception | LinkageError cleanup) {
                throw new Exception("libbox start and cleanup failed");
            }
            throw new XrayConfig.InvalidProfile(diagnosticMessage);
        }
    }

    static String compileProfile(Profile profile) throws XrayConfig.InvalidProfile {
        return SingBoxConfig.create(profile);
    }

    @Override public boolean isRunning() { return running; }

    @Override public String connectionDiagnostic() {
        StringBuilder detail = new StringBuilder();
        synchronized (diagnostic) {
            for (String category : diagnostic) {
                if (detail.length() > 0) detail.append("\n");
                detail.append("libbox: ").append(category);
            }
        }
        if (expectsInterface && platform != null && !platform.defaultInterfaceReady())
            detail.append("\nlibbox: нет активного сетевого интерфейса");
        return detail.toString();
    }

    @Override public Checks.Result verify(BooleanSupplier cancelled) {
        String tcp = "";
        if (preflight && endpointPort>0 && !cancelled.getAsBoolean()) {
            try (Socket socket = new Socket()) {
                // A separate TCP reachability diagnostic, NOT proof of a VPN connection.
                platform.prepareDiagnosticSocket(socket);
                long start = System.nanoTime();
                socket.connect(new InetSocketAddress(endpointHost, endpointPort), 3500);
                tcp = "TCP сервера: доступен · " + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) + " мс";
            } catch (Exception e) {
                tcp = "TCP сервера: " + Checks.reason(e);
            }
        }
        Checks.Result result = Checks.runHttp200(this::measure, cancelled);
        StringBuilder details = new StringBuilder(tcp);
        if (!result.errors.isEmpty()) {
            if (details.length() > 0) details.append("\n");
            details.append("HTTPS через sing-box:\n").append(result.errors);
        }
        synchronized (diagnostic) {
            for (String category : diagnostic) {
                if (details.length() > 0) details.append("\n");
                details.append("libbox: ").append(category);
            }
        }
        // On success, TCP reachability is informational only. No direct HTTP fallback.
        if (result.ms >= 0) return result;
        return new Checks.Result(result.ms, details.toString(), result.valid);
    }

    @Override public long measure(String url) throws Exception {
        CommandServer activeServer = server;
        if (!running || activeServer == null) throw new IllegalStateException("libbox not running");
        // Upstream CommandServer.newHTTPClient routes via the current box router.
        // Never use Libbox.newHTTPClient or TrySocks5 (the latter permits direct fallback).
        FutureTask<Long> request = new FutureTask<>(() -> {
            HTTPClient client = activeServer.newHTTPClient();
            try {
                HTTPRequest http = client.newRequest();
                http.setURL(url);
                http.setMethod("GET");
                long start = System.nanoTime();
                http.execute().getContent();
                return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
            } finally {
                client.close();
            }
        });
        Thread thread = new Thread(request, "libbox-https-check");
        thread.setDaemon(true);
        thread.start();
        try {
            return request.get(8, TimeUnit.SECONDS);
        } catch (TimeoutException timeout) {
            request.cancel(true);
            // Native call interruption is not guaranteed; the lifecycle closes its
            // routed service on failed verification. Do not report success.
            throw new SocketTimeoutException("libbox HTTPS check timeout");
        } catch (InterruptedException interrupted) {
            request.cancel(true);
            Thread.currentThread().interrupt();
            throw interrupted;
        } catch (ExecutionException failed) {
            Throwable cause = failed.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            if (cause instanceof LinkageError) throw (LinkageError) cause;
            throw new Exception("libbox HTTPS check failed");
        }
    }

    @Override public void stop() throws Exception {
        running = false;
        CommandServer previous = server;
        if (previous == null) return;
        try {
            try {
                previous.closeService();
            } finally {
                previous.close();
                server = null;
            }
        } catch (Exception | LinkageError failure) {
            throw new Exception("libbox service shutdown failed");
        }
    }

    @Override public void dispose() throws Exception {
        try {
            stop();
        } finally {
            SingBoxPlatform bridge = platform;
            platform = null;
            if (bridge != null) bridge.close();
        }
    }

    // The host schedules shutdown on its serial worker. Never close from a native callback.
    @Override public void serviceStop() { stopped.run(); }
    @Override public void serviceReload() { throw unsupported(); }
    @Override public SystemProxyStatus getSystemProxyStatus() { return new SystemProxyStatus(); }
    @Override public void setSystemProxyEnabled(boolean enabled) { throw unsupported(); }
    @Override public void triggerNativeCrash() { throw unsupported(); }
    @Override public void writeDebugMessage(String message) {
        String category = Checks.classify(message);
        if (category == null) return;
        synchronized (diagnostic) {
            if (diagnostic.size() < 8 || Checks.localNetworkFailure(category)) diagnostic.add(category);
        }
    }
    @Override public int connectSSHAgent() { throw unsupported(); }

    static UnsupportedOperationException unsupported() {
        return new UnsupportedOperationException("libbox platform feature disabled");
    }
}

