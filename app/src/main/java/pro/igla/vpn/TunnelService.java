package pro.igla.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;

import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;



import static pro.igla.vpn.IglaApp.State;

public final class TunnelService extends VpnService {
    static final String SPEED = "pro.igla.vpn.SPEED";
    static final String CHECK = "pro.igla.vpn.CHECK";
    static final String SWITCH = "pro.igla.vpn.SWITCH";
    static final String CONNECT = "pro.igla.vpn.CONNECT";
    static final String DISCONNECT = "pro.igla.vpn.DISCONNECT";
    private static final String CHANNEL = "vpn";
    private static final int NOTIFICATION = 5;

    // Serialize start/stop across service recreation, including revocation during startLoop.
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();
    private IglaApp app;
    private volatile boolean stopping;
    private boolean started;
    private boolean measuringSpeed;
    private volatile boolean restarting;
    private String currentConfig;
    private VpnEngine.Session core;
    private TunLease tun;

    @Override public void onCreate() {
        super.onCreate();
        app = (IglaApp) getApplication();
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW));
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && SPEED.equals(intent.getAction())) {
            if (started && !stopping && app.state == State.ACTIVE && !app.engines.usesHostTun() && !measuringSpeed) {
                measuringSpeed = true;
                app.report = "Измерение через TUN (до 1 МиБ)…";
                app.refresh();
                worker.execute(this::measureActiveSpeed);
            }
        } else if (intent != null && SWITCH.equals(intent.getAction()) && started && !stopping) {
            int next = app.selected;
            int previous = app.active;
            Profile target = app.profiles.get(next);
            worker.execute(() -> switchTunnel(next, previous, target));
        } else if (intent == null || (!CONNECT.equals(intent.getAction()) && !CHECK.equals(intent.getAction()))) {
            stopTunnel(null);
        } else if (!started && !stopping) {
            started = true;
            try {
                startForeground(NOTIFICATION, notification("Проверка сервера…"));
                if (prepare(this) != null || app.profiles.isEmpty()) {
                    stopTunnel("Нет разрешения VPN или выбранного сервера");
                } else {
                    int index = app.selected;
                    Profile profile = app.profiles.get(index);
                    boolean checkOnly = CHECK.equals(intent.getAction());
                    worker.execute(() -> startTunnel(index, profile, checkOnly));
                }
            } catch (RuntimeException e) {
                stopTunnel("Android не разрешил запуск VPN · " + e.getClass().getSimpleName());
            }
        }
        return START_NOT_STICKY;
    }

    private Notification notification(String text) {
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, TunnelService.class).setAction(DISCONNECT), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle("igLA VPN")
                .setContentText(text).setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
                .addAction(new Notification.Action.Builder(null, getString(R.string.disconnect), stop).build()).build();
    }

    private static final class VerificationFailure extends Exception {
        VerificationFailure(String stage, Checks.Result result) {
            super(stage + " · " + (result.errors.isEmpty() ? "нет ответа" : result.errors));
        }
    }

    private static String safeReason(Throwable failure) {
        return failure instanceof VerificationFailure ? failure.getMessage() : Checks.reason(failure);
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
        if (app.engines.usesHostTun()) return "TUN не проверен";
        stage(state, "Проверка обычного HTTPS через TUN…");
        TunTraffic traffic = new TunTraffic(this, () -> stopping);
        Checks.Result result = requireVerified(traffic.verify(), "TUN не пропускает HTTPS");
        stage(state, "Измерение загрузки через TUN…");
        try {
            return "TUN · " + result.ms + " мс · " + TunTraffic.speedLabel(traffic.download(TunTraffic.AUTO_BYTES));
        } catch (Exception failure) {
            String reason = Checks.reason(failure);
            app.main.post(() -> app.error("Скорость через TUN · " + reason));
            return "TUN · " + result.ms + " мс · скорость не измерена";
        }
    }

    private void measureActiveSpeed() {
        String detail;
        try {
            TunTraffic traffic = new TunTraffic(this, () -> stopping);
            requireVerified(traffic.verify(), "TUN не пропускает HTTPS");
            detail = "TUN · загрузка " + TunTraffic.speedLabel(traffic.download(TunTraffic.MANUAL_BYTES));
        } catch (Exception failure) {
            detail = "Проверка TUN/скорости · " + safeReason(failure);
        }
        String result = detail;
        app.main.post(() -> {
            measuringSpeed = false;
            if (stopping || app.state != State.ACTIVE) return;
            app.report = result;
            if (result.startsWith("Проверка")) app.error(result);
            app.refresh();
        });
    }

    private void startTunnel(int index, Profile profile, boolean checkOnly) {
        String engine = app.engines.name();
        String stage = "Инициализация " + engine;
        restarting = true;
        try {
            String config = app.engines.compile(profile, true);
            stage = "Проверка сервера";
            Checks.Result checked = null;
            if (app.engines.supportsProbe()) {
                checked = app.engines.probe(profile, () -> stopping);
                if (!checkOnly) requireVerified(checked, "Предварительная проверка");
            }
            if (stopping) return;
            core = app.engines.open(this, () -> {
                if (!restarting && !stopping) app.main.post(() -> {
                    if (!restarting && !stopping) stopTunnel("Ядро " + engine + " остановлено");
                });
            }, code -> app.main.post(() -> app.error(engine + " · код " + code)));
            if (!app.engines.supportsProbe()) checked = sessionPreflight(config);
            if (stopping) return;
            if (checkOnly) {
                Checks.Result result = checked;
                app.main.post(() -> {
                    if (stopping) return;
                    app.latency.put(index, result.ms);
                    stopTunnel(result.ms < 0 ? "Проверка · " + result.errors : null,
                            result.ms >= 0 ? "Сервер доступен · " + result.ms + " мс" : null);
                });
                return;
            }
            requireVerified(checked, "Предварительная проверка");
            if (stopping) return;
            stage(State.STARTING, "Сервер доступен · подключение…");
            stage = "Создание интерфейса VPN";
            // Xray excludes the host UID; libbox protects its own sockets.
            if (app.engines.usesHostTun()) tun = TunLease.establish(new Builder().setSession("igLA VPN").setMtu(XrayConfig.MTU)
                    .addAddress("10.83.0.2", 30).addRoute("0.0.0.0", 0)
                    .addAddress("fd83:1::2", 126).addRoute("::", 0)
                    .addDnsServer("1.1.1.1").addDnsServer("1.0.0.1")
                    .addDisallowedApplication(getPackageName()));
            if (stopping) return;
            stage = "Запуск " + engine;
            core.start(config, tun == null ? -1 : tun.fd());
            if (!core.isRunning()) throw new IllegalStateException();
            stage = "Проверка после запуска";
            stage(State.STARTING, "Проверка трафика VPN…");
            Checks.Result result = requireVerified(core.verify(() -> stopping), stage);
            if (!core.isRunning()) throw new IllegalStateException();
            String traffic = verifyTraffic(State.STARTING);
            if (stopping) return;
            currentConfig = config;
            app.main.post(() -> onVerified(index, result, traffic));
        } catch (Exception | LinkageError e) {
            if (!stopping) {
                String reason = stage + " · " + safeReason(e);
                app.main.post(() -> stopTunnel(reason));
            }
        } finally {
            restarting = false;
        }
    }

    // Xray can probe before stopping its old core. A session-only libbox probe
    // temporarily stops the old core but keeps Android's TUN (no direct fallback).
    private void switchTunnel(int next, int previous, Profile target) {
        if (stopping) return;
        restarting = true;
        boolean changedCore = false;
        try {
            String replacement = app.engines.compile(target, true);
            if (app.engines.supportsProbe()) {
                requireVerified(app.engines.probe(target, () -> stopping), "Предварительная проверка");
            }
            if (stopping) return;
            changedCore = true;
            core.stop();
            if (stopping) return;
            if (!app.engines.supportsProbe()) requireVerified(sessionPreflight(replacement), "Предварительная проверка");
            if (stopping) return;
            stage(State.SWITCHING, "Сервер доступен · переключение…");
            core.start(replacement, tun == null ? -1 : tun.fd());
            if (!core.isRunning()) throw new IllegalStateException();
            stage(State.SWITCHING, "Проверка трафика нового VPN…");
            Checks.Result result = requireVerified(core.verify(() -> stopping), "Проверка после запуска");
            if (!core.isRunning()) throw new IllegalStateException();
            String traffic = verifyTraffic(State.SWITCHING);
            if (stopping) return;
            currentConfig = replacement;
            app.main.post(() -> onVerified(next, result, traffic));
        } catch (Exception | LinkageError e) {
            if (stopping) return;
            String reason = safeReason(e);
            app.main.post(() -> app.error(app.tag(next) + " · переключение · " + reason));
            try {
                if (changedCore || !core.isRunning()) {
                    core.stop();
                    if (stopping) return;
                    core.start(currentConfig, tun == null ? -1 : tun.fd());
                    if (!core.isRunning()) throw new IllegalStateException();
                }
                Checks.Result restored = requireVerified(core.verify(() -> stopping), "Проверка отката");
                if (!core.isRunning()) throw new IllegalStateException();
                String traffic = verifyTraffic(State.SWITCHING);
                app.main.post(() -> {
                    if (stopping) return;
                    app.report = "Смена не удалась · прежний сервер активен";
                    onVerified(previous, restored, traffic);
                });
            } catch (Exception | LinkageError rollback) {
                if (!stopping) app.main.post(() -> stopTunnel("Не удалось восстановить VPN · " + safeReason(rollback)));
            }
        } finally {
            restarting = false;
        }
    }

    private void onVerified(int index, Checks.Result result, String traffic) {
        if (stopping) return;
        app.active = index;
        app.latency.put(index, result.ms);
        if (!result.errors.isEmpty()) app.error(app.tag(index) + " · проверка " + app.engines.name() + "\n" + result.errors);
        getSystemService(NotificationManager.class).notify(NOTIFICATION, notification("VPN включён · " + app.tag(index)));
        app.update(State.ACTIVE, "Подключено · " + result.ms + " мс ядро · " + traffic);
    }

    private void stopTunnel(String reason) { stopTunnel(reason, null); }

    private void stopTunnel(String reason, String successDetail) {
        if (stopping) return;
        stopping = true;
        if (reason != null) app.error(reason);
        app.update(State.STOPPING, "Отключение…");
        worker.execute(() -> {
            try {
                if (core != null) core.dispose();
            } catch (Exception | LinkageError e) {
                app.main.post(() -> app.error("Ошибка остановки " + app.engines.name()));
            } finally {
                core = null;
                try {
                    if (tun != null) tun.close();
                } catch (IOException e) {
                    app.main.post(() -> app.error("Ошибка закрытия интерфейса VPN"));
                }
                tun = null;
                app.main.post(() -> {
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                    app.update(State.IDLE, successDetail != null ? successDetail : reason == null ? "VPN отключён" : reason);
                });
            }
        });
    }

    @Override public void onRevoke() {
        app.main.post(() -> stopTunnel("Система отозвала разрешение VPN"));
    }

    @Override public void onDestroy() {
        stopTunnel(null);
        super.onDestroy();
    }
}
