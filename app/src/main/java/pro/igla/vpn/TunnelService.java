package pro.igla.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import go.Seq;
import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

import static pro.igla.vpn.IglaApp.State;

public final class TunnelService extends VpnService {
    static final String CONNECT = "pro.igla.vpn.CONNECT";
    static final String DISCONNECT = "pro.igla.vpn.DISCONNECT";
    private static final String CHANNEL = "vpn";
    private static final int NOTIFICATION = 5;

    // Serialize start/stop across service recreation, including revocation during startLoop.
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();
    private IglaApp app;
    private volatile boolean stopping;
    private boolean started;
    private CoreController core;
    private ParcelFileDescriptor tun;

    @Override public void onCreate() {
        super.onCreate();
        app = (IglaApp) getApplication();
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW));
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent == null || !CONNECT.equals(intent.getAction())) {
            stopTunnel(null);
        } else if (!started && !stopping) {
            started = true;
            try {
                startForeground(NOTIFICATION, notification("Подключение…"));
                if (prepare(this) != null || app.profiles.isEmpty()) {
                    stopTunnel("Нет разрешения VPN или выбранного сервера");
                } else {
                    Profile profile = app.profiles.get(app.selected);
                    worker.execute(() -> startTunnel(profile));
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

    private void startTunnel(Profile profile) {
        String stage = "Инициализация Xray";
        try {
            String config = XrayConfig.create(profile);
            Seq.setContext(getApplicationContext());
            Libv2ray.initCoreEnv(getFilesDir().getAbsolutePath(), "");
            core = Libv2ray.newCoreController(new CoreCallbackHandler() {
                @Override public long startup() { return 0; }
                @Override public long shutdown() {
                    app.main.post(() -> stopTunnel("Ядро Xray остановлено"));
                    return 0;
                }
                @Override public long onEmitStatus(long code, String message) {
                    if (code != 0) app.main.post(() -> app.error("Xray · код " + code));
                    return 0;
                }
            });
            if (stopping) return;
            stage = "Создание интерфейса VPN";
            // The core and subscription client run under our UID. Keep their sockets out of TUN.
            tun = new Builder().setSession("igLA VPN").setMtu(XrayConfig.MTU)
                    .addAddress("10.83.0.2", 30).addRoute("0.0.0.0", 0)
                    .addAddress("fd83:1::2", 126).addRoute("::", 0)
                    .addDnsServer("1.1.1.1").addDnsServer("1.0.0.1")
                    .addDisallowedApplication(getPackageName()).establish();
            if (tun == null) throw new SecurityException();
            if (stopping) return;
            stage = "Запуск Xray · проверьте настройки сервера";
            core.startLoop(config, tun.getFd());
            if (!core.getIsRunning()) throw new IllegalStateException();
            app.main.post(this::onStarted);
        } catch (XrayConfig.InvalidProfile e) {
            app.main.post(() -> stopTunnel(e.getMessage()));
        } catch (Exception | LinkageError e) {
            String reason = stage + " · " + e.getClass().getSimpleName();
            app.main.post(() -> stopTunnel(reason));
        }
    }

    private void onStarted() {
        if (stopping) return;
        getSystemService(NotificationManager.class).notify(NOTIFICATION, notification("VPN включён"));
        app.update(State.ACTIVE, "VPN включён · проверка связи…");
        CoreController running = core;
        // stopLoop cancels outstanding probes. Keep the shutdown queue free.
        new Thread(() -> {
            try {
                long ms = running.measureDelay("https://connectivitycheck.gstatic.com/generate_204");
                app.main.post(() -> {
                    if (!stopping) app.update(State.ACTIVE, "Подключено · " + ms + " мс");
                });
            } catch (Exception e) {
                app.main.post(() -> {
                    if (stopping) return;
                    app.error("Нет ответа при проверке связи через Xray");
                    app.update(State.ACTIVE, "VPN включён · связь не подтверждена");
                });
            }
        }, "vpn-check").start();
    }

    private void stopTunnel(String reason) {
        if (stopping) return;
        stopping = true;
        if (reason != null) app.error(reason);
        app.update(State.STOPPING, "Отключение…");
        worker.execute(() -> {
            try {
                if (core != null) core.stopLoop();
            } catch (Exception | LinkageError e) {
                app.main.post(() -> app.error("Ошибка остановки Xray"));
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
