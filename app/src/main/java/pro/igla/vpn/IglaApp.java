package pro.igla.vpn;

import android.app.Application;
import android.content.SharedPreferences;
import android.os.Handler;
import android.os.Looper;

import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.text.DateFormat;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.SSLException;

/** Activity and service share a process. Only the main thread publishes state changes. */
public final class IglaApp extends Application {
    enum State { IDLE, IMPORTING, PERMISSION, STARTING, ACTIVE, STOPPING }

    private final ExecutorService imports = Executors.newSingleThreadExecutor();
    final Handler main = new Handler(Looper.getMainLooper());
    private final ArrayDeque<String> errors = new ArrayDeque<>();
    private SharedPreferences prefs;
    List<Profile> profiles = Collections.emptyList();
    int selected;
    State state = State.IDLE;
    String detail = "VPN отключён";
    Runnable listener;

    @Override public void onCreate() {
        super.onCreate();
        prefs = getSharedPreferences("servers", MODE_PRIVATE);
        String saved = prefs.getString("profiles", "");
        if (!saved.isEmpty()) {
            try {
                profiles = Subscription.decode(saved);
                selected = Math.max(0, Math.min(prefs.getInt("index", 0), profiles.size() - 1));
            } catch (IllegalArgumentException e) {
                error("Не удалось восстановить список серверов");
            }
        }
    }

    void select(int index) {
        selected = index;
        prefs.edit().putInt("index", index).apply();
        update(State.IDLE, "VPN отключён");
    }

    void importServers(String input) {
        update(State.IMPORTING, "Загрузка…");
        imports.execute(() -> {
            try {
                List<Profile> result = input.startsWith("https://")
                        ? Subscription.fetch(input) : Subscription.decode(input);
                StringBuilder saved = new StringBuilder();
                for (Profile p : result) saved.append(p.raw).append('\n');
                prefs.edit().putString("profiles", saved.toString()).putInt("index", 0).apply();
                main.post(() -> {
                    profiles = result;
                    selected = 0;
                    update(State.IDLE, "Импортировано серверов: " + profiles.size());
                });
            } catch (Exception e) {
                main.post(() -> fail("Ошибка импорта · " + diagnostic(e)));
            }
        });
    }

    void update(State next, String text) {
        state = next;
        detail = text;
        if (listener != null) listener.run();
    }

    void error(String safeText) {
        if (errors.size() == 50) errors.removeLast();
        errors.addFirst(DateFormat.getTimeInstance().format(new Date()) + "  " + safeText);
    }

    void fail(String safeText) {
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
        if (m != null && (m.matches("HTTP [0-9]{3}") || Arrays.asList(
                "Server returned HTML, not a subscription", "JSON subscription not supported yet",
                "Unsupported subscription format", "No supported profiles", "Too many redirects",
                "Insecure redirect rejected", "Redirect without Location", "Subscription too large",
                "HTTPS required").contains(m))) return m;
        return e.getClass().getSimpleName();
    }
}
