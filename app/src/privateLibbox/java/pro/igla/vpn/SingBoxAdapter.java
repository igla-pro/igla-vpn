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
    private final Runnable stopped;
    private SingBoxPlatform platform;
    private CommandServer server;
    private boolean running;
    private String endpointHost;
    private int endpointPort;
    private boolean preflight;
    private final Set<String> diagnostic = new LinkedHashSet<>();

    SingBoxAdapter(VpnService service, Runnable stopped) {
        this.service = service;
        this.stopped = stopped;
    }

    private static synchronized void initialize(VpnService service) throws Exception {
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

    @Override public void startPreflight(String config) throws Exception {
        startService(PreflightConfig.singBox(config), false);
    }

    private void startService(String config, boolean expectTun) throws Exception {
        if (server != null) throw new IllegalStateException("Invalid libbox start");
        if (VpnService.prepare(service) != null) throw new SecurityException("VPN permission unavailable");
        String stage = "инициализация";
        synchronized (diagnostic) { diagnostic.clear(); }
        try {
            initialize(service);
            JSONObject outbound = new JSONObject(config).getJSONArray("outbounds").getJSONObject(0);
            endpointHost = outbound.getString("server");
            endpointPort = outbound.getInt("server_port");
            preflight = !expectTun;
            stage = "проверка конфигурации";
            Libbox.checkConfig(config);
            if (platform == null) platform = new SingBoxPlatform(service);
            platform.prepareStart();
            stage = "создание CommandServer";
            server = Libbox.newCommandServer(this, platform);
            server.start();
            stage = "запуск конфигурации";
            server.startOrReloadService(config, new OverrideOptions());
            if (platform.openedThisStart() != expectTun) throw new IllegalStateException("Unexpected libbox TUN state");
            running = true;
        } catch (Exception | LinkageError failure) {
            try {
                stop();
            } catch (Exception | LinkageError cleanup) {
                throw new Exception("libbox start and cleanup failed");
            }
            throw new XrayConfig.InvalidProfile("sing-box · " + stage + " · " + Checks.reason(failure));
        }
    }

    static String compileProfile(Profile profile) throws XrayConfig.InvalidProfile {
        try {
            return compile(profile);
        } catch (org.json.JSONException | IllegalArgumentException invalid) {
            throw new XrayConfig.InvalidProfile("libbox · некорректные параметры Shadowsocks");
        }
    }

    // Start with one structured protocol; imported JSON cannot create listeners or direct routes.
    private static String compile(Profile profile) throws org.json.JSONException, XrayConfig.InvalidProfile {
        if (!"ss".equals(profile.protocol)) throw new XrayConfig.InvalidProfile("libbox · ожидается Shadowsocks");
        JSONObject proxy = new JSONObject(XrayConfig.createProbe(profile)).getJSONArray("outbounds").getJSONObject(0);
        JSONObject stream = proxy.getJSONObject("streamSettings");
        if (!"none".equals(stream.getString("security")) || !"tcp".equals(stream.getString("network"))
                || stream.has("tcpSettings")) {
            throw new XrayConfig.InvalidProfile("libbox · транспорт Shadowsocks не поддерживается");
        }
        JSONObject ss = proxy.getJSONObject("settings");
        String address = ss.getString("address");
        if (!address.matches("[0-9]+(?:\\.[0-9]+){3}") && !address.contains(":")) {
            throw new XrayConfig.InvalidProfile("libbox · для начального подключения нужен IP сервера");
        }
        return new JSONObject()
                .put("log", new JSONObject().put("level", "warn").put("timestamp", false))
                .put("inbounds", new JSONArray().put(new JSONObject().put("type", "tun").put("tag", "tun")
                        .put("address", new JSONArray().put("10.83.0.2/30").put("fd83:1::2/126"))
                        .put("mtu", XrayConfig.MTU).put("auto_route", true).put("strict_route", true)))
                .put("outbounds", new JSONArray().put(new JSONObject().put("type", "shadowsocks").put("tag", "proxy")
                        .put("server", address).put("server_port", ss.getInt("port"))
                        .put("method", ss.getString("method")).put("password", ss.getString("password"))))
                .put("dns", new JSONObject().put("servers", new JSONArray()
                        .put(new JSONObject().put("type", "https").put("tag", "vpn-dns")
                                .put("server", "1.1.1.1").put("detour", "proxy")))
                        .put("final", "vpn-dns"))
                .put("route", new JSONObject().put("auto_detect_interface", true).put("final", "proxy")
                        .put("rules", new JSONArray().put(new JSONObject().put("inbound", "tun").put("port", 53)
                                .put("action", "hijack-dns"))))
                .toString();
    }

    @Override public boolean isRunning() { return running; }

    @Override public Checks.Result verify(BooleanSupplier cancelled) {
        String tcp = "";
        if (preflight && !cancelled.getAsBoolean()) {
            try (Socket socket = new Socket()) {
                // A separate TCP reachability diagnostic, NOT proof of a VPN connection.
                if (!service.protect(socket)) throw new java.io.IOException("socket protection failed");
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
            details.append("HTTPS через Shadowsocks:\n").append(result.errors);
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
            if (diagnostic.size() < 8) diagnostic.add(category);
        }
    }
    @Override public int connectSSHAgent() { throw unsupported(); }

    static UnsupportedOperationException unsupported() {
        return new UnsupportedOperationException("libbox platform feature disabled");
    }
}
