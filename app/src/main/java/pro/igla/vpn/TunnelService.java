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
    private volatile boolean restarting;
    private volatile int session;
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
        if (intent != null && SWITCH.equals(intent.getAction()) && started && !stopping) {
            int next = app.selected;
            int previous = app.active;
            session++;
            Profile target = app.profiles.get(next);
            worker.execute(() -> switchTunnel(next, previous, target));
        } else if (intent == null || !CONNECT.equals(intent.getAction())) {
            stopTunnel(null);
        } else if (!started && !stopping) {
            started = true;
            try {
                startForeground(NOTIFICATION, notification("Подключение…"));
                if (prepare(this) != null || app.profiles.isEmpty()) {
                    stopTunnel("Нет разрешения VPN или выбранного сервера");
                } else {
                    int index = app.selected;
                    Profile profile = app.profiles.get(index);
                    worker.execute(() -> startTunnel(index, profile));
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

    private void startTunnel(int index, Profile profile) {
        String engine = app.engines.name();
        String stage = "Инициализация " + engine;
        try {
            String config = app.engines.compile(profile, true);
            core = app.engines.open(this, () -> {
                if (!restarting && !stopping) app.main.post(() -> stopTunnel("Ядро " + engine + " остановлено"));
            }, code -> app.main.post(() -> app.error(engine + " · код " + code)));
            if (stopping) return;
            stage = "Создание интерфейса VPN";
            // The core and subscription client run under our UID. Keep their sockets out of TUN.
            if (app.engines.usesHostTun()) tun = TunLease.establish(new Builder().setSession("igLA VPN").setMtu(XrayConfig.MTU)
                    .addAddress("10.83.0.2", 30).addRoute("0.0.0.0", 0)
                    .addAddress("fd83:1::2", 126).addRoute("::", 0)
                    .addDnsServer("1.1.1.1").addDnsServer("1.0.0.1")
                    .addDisallowedApplication(getPackageName()));
            if (stopping) return;
            stage = "Запуск " + engine + " · проверьте настройки сервера";
            currentConfig = config;
            core.start(config, tun == null ? -1 : tun.fd());
            if (!core.isRunning()) throw new IllegalStateException();
            app.main.post(() -> onStarted(index));
        } catch (XrayConfig.InvalidProfile e) {
            app.main.post(() -> stopTunnel(app.tag(index) + " · " + e.getMessage()));
        } catch (Exception | LinkageError e) {
            String reason = stage + " · " + Checks.reason(e);
            app.main.post(() -> stopTunnel(reason));
        }
    }

    // Reuse Android's TUN. Xray owns only its duplicate, so switching never opens
    // a route outside the VPN. Restore the old config if the replacement fails.
    private void switchTunnel(int next, int previous, Profile target) {
        if (stopping) return;
        restarting = true;
        try {
            String replacement = app.engines.compile(target, true);
            core.stop();
            if (stopping) return;
            core.start(replacement, tun == null ? -1 : tun.fd());
            if (!core.isRunning()) throw new IllegalStateException();
            currentConfig = replacement;
            app.main.post(() -> onStarted(next));
        } catch (Exception | LinkageError e) {
            String reason = Checks.reason(e);
            app.main.post(() -> app.error(app.tag(next) + " · переключение · " + reason));
            if (stopping) return;
            try {
                if (!core.isRunning()) core.start(currentConfig, tun == null ? -1 : tun.fd());
                if (!core.isRunning()) throw new IllegalStateException();
                app.main.post(() -> {
                    if (stopping) return;
                    app.report = "Смена не удалась · прежний сервер активен";
                    onStarted(previous);
                });
            } catch (Exception | LinkageError rollback) {
                app.main.post(() -> stopTunnel("Не удалось восстановить VPN · " + Checks.reason(rollback)));
            }
        } finally {
            restarting = false;
        }
    }

    private void onStarted(int index) {
        if (stopping) return;
        app.active = index;
        getSystemService(NotificationManager.class).notify(NOTIFICATION, notification("VPN включён · " + app.tag(index)));
        if (!app.engines.supportsProbe()) {
            app.update(State.ACTIVE, "VPN включён · " + app.engines.name());
            return;
        }
        app.update(State.ACTIVE, "Проверка связи…");
        VpnEngine.Session running = core;
        int token = ++session;
        new Thread(() -> {
            Checks.Result result = Checks.run(running::measure, () -> stopping || token != session);
            app.main.post(() -> {
                if (stopping || token != session || app.state != State.ACTIVE) return;
                if (!result.errors.isEmpty()) app.error(app.tag(index) + " · туннель Xray\n" + result.errors);
                app.latency.put(index, result.ms);
                app.update(State.ACTIVE, result.ms >= 0 ? "Подключено · " + result.ms + " мс"
                        : "VPN включён · нет ответа");
            });
        }, "vpn-check").start();
    }

    private void stopTunnel(String reason) {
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
                    app.update(State.IDLE, reason == null ? "VPN отключён" : reason);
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
