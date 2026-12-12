package pro.igla.vpn;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

import static pro.igla.vpn.IglaApp.State;

public final class MainActivity extends Activity {
    private static final int VPN = 1, NOTIFICATIONS = 2;
    private IglaApp app;
    private EditText input;
    private TextView status;
    private Button load, toggle;
    private ListView servers;
    private List<Profile> displayed;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        app = (IglaApp) getApplication();
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.rgb(16, 20, 30));
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(pad + insets.getSystemWindowInsetLeft(), pad + insets.getSystemWindowInsetTop(),
                    pad + insets.getSystemWindowInsetRight(), pad + insets.getSystemWindowInsetBottom());
            return insets;
        });

        TextView title = new TextView(this);
        title.setText(getString(R.string.title, BuildConfig.VERSION_NAME));
        title.setTextSize(26);
        root.addView(title);
        input = new EditText(this);
        input.setHint(R.string.server_hint);
        input.setSingleLine();
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        root.addView(input);
        load = new Button(this);
        load.setText(R.string.import_servers);
        load.setOnClickListener(v -> {
            String value = input.getText().toString().trim();
            if (value.isEmpty()) {
                input.setError("Введите ссылку");
                return;
            }
            input.setText("");
            app.importServers(value);
        });
        root.addView(load);
        status = new TextView(this);
        status.setPadding(0, pad / 2, 0, pad / 2);
        root.addView(status);
        servers = new ListView(this);
        servers.setChoiceMode(ListView.CHOICE_MODE_SINGLE);
        servers.setOnItemClickListener((parent, view, position, id) -> app.select(position));
        root.addView(servers, new LinearLayout.LayoutParams(-1, 0, 1));
        toggle = new Button(this);
        toggle.setOnClickListener(v -> {
            if (app.state == State.IDLE) requestVpn();
            else disconnect();
        });
        root.addView(toggle);
        Button log = new Button(this);
        log.setText(R.string.journal);
        log.setOnClickListener(v -> new AlertDialog.Builder(this).setTitle(R.string.journal)
                .setMessage(app.journal()).setPositiveButton("Закрыть", null)
                .setNeutralButton("Очистить", (dialog, which) -> app.clearJournal()).show());
        root.addView(log);
        setContentView(root);
    }

    @Override protected void onStart() {
        super.onStart();
        app.listener = this::render;
        render();
    }

    @Override protected void onStop() {
        app.listener = null;
        super.onStop();
    }

    private void render() {
        if (displayed != app.profiles) {
            displayed = app.profiles;
            List<String> names = new ArrayList<>();
            for (Profile p : displayed) names.add((names.size() + 1) + ". " + XrayConfig.label(p));
            servers.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_list_item_single_choice, names));
            if (!names.isEmpty()) {
                servers.setItemChecked(app.selected, true);
                servers.setSelection(app.selected);
            }
        }
        boolean idle = app.state == State.IDLE;
        boolean canStop = app.state == State.ACTIVE || app.state == State.STARTING;
        load.setEnabled(idle);
        input.setEnabled(idle);
        servers.setEnabled(idle);
        status.setText(app.detail);
        toggle.setText(canStop || app.state == State.STOPPING ? R.string.disconnect : R.string.connect);
        toggle.setEnabled(canStop || (idle && !displayed.isEmpty()));
    }

    private void requestVpn() {
        app.update(State.PERMISSION, "Ожидание разрешения…");
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                && !getPreferences(MODE_PRIVATE).getBoolean("asked", false)) {
            getPreferences(MODE_PRIVATE).edit().putBoolean("asked", true).apply();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFICATIONS);
        } else {
            prepareVpn();
        }
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        // Notification permission is optional for foreground VPNs.
        if (request == NOTIFICATIONS && app.state == State.PERMISSION) prepareVpn();
    }

    private void prepareVpn() {
        try {
            Intent consent = VpnService.prepare(this);
            if (consent == null) connect();
            else startActivityForResult(consent, VPN);
        } catch (RuntimeException e) {
            app.fail("Не удалось запросить разрешение VPN");
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == VPN && app.state == State.PERMISSION) {
            if (result == RESULT_OK) connect();
            else app.fail("Разрешение VPN не получено");
        }
    }

    private void connect() {
        app.update(State.STARTING, "Подключение…");
        try {
            startForegroundService(new Intent(this, TunnelService.class).setAction(TunnelService.CONNECT));
        } catch (RuntimeException e) {
            app.fail("Не удалось запустить VPN · " + e.getClass().getSimpleName());
        }
    }

    private void disconnect() {
        State previous = app.state;
        app.update(State.STOPPING, "Отключение…");
        try {
            startService(new Intent(this, TunnelService.class).setAction(TunnelService.DISCONNECT));
        } catch (RuntimeException e) {
            app.error("Ошибка отключения VPN");
            app.update(previous, "Не удалось отключиться");
        }
    }
}
