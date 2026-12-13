package pro.igla.vpn;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.content.res.ColorStateList;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.text.*;
import android.view.*;
import android.widget.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static pro.igla.vpn.IglaApp.State;

public final class MainActivity extends Activity {
    private static final int VPN = 1, NOTIFICATIONS = 2, EXPORT = 3;
    private static final int BG = 0xff09121f, PANEL = 0xff132135, INK = 0xfff2f6ff,
            MUTED = 0xffa5b6d1, MINT = 0xff6ae9c3, BLUE = 0xffa0baff, PEACH = 0xffffb591;
    private IglaApp app;
    private TextView status, heroName, badge, count, summary, report;
    private Button load, toggle, stop, auto, check, scan, export, engineChoice;
    private boolean checkOnly, scanPending;
    private double scanMinimum = 2.0;
    private ListView servers;
    private ServerList adapter;
    private Landscape landscape;
    private EditText filter;
    private boolean resumed, compact;
    private List<Profile> displayed;

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    private GradientDrawable shape(int color, int radius, int edge) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(radius));
        if (edge != 0) bg.setStroke(dp(1), edge);
        return bg;
    }

    private LinearLayout box(boolean vertical) {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(vertical ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
        layout.setGravity(vertical ? Gravity.START : Gravity.CENTER_VERTICAL);
        return layout;
    }

    private void flex(LinearLayout parent, View child) {
        parent.addView(child, new LinearLayout.LayoutParams(0, -2, 1));
    }

    private TextView text(String title, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextSize(size);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        t.setSingleLine();
        t.setEllipsize(TextUtils.TruncateAt.END);
        return t;
    }

    private Button button(String label, int color, int background) {
        Button b = new Button(this);
        b.setAllCaps(false);
        b.setText(label);
        b.setTextSize(14);
        b.setTextColor(color);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(dp(42));
        b.setMinimumHeight(dp(42));
        b.setGravity(Gravity.CENTER);
        b.setPadding(dp(12), dp(9), dp(12), dp(9));
        b.setStateListAnimator(null);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x405588aa),
                shape(background, 14, 0), null));
        return b;
    }

    private EditText field(String hint) {
        EditText edit = new EditText(this);
        edit.setSingleLine();
        edit.setTextSize(15);
        edit.setHint(hint);
        edit.setTextColor(INK);
        edit.setHintTextColor(MUTED);
        edit.setPadding(dp(14), dp(10), dp(14), dp(10));
        edit.setBackground(shape(PANEL, 14, 0xff273953));
        return edit;
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        checkOnly = saved != null && saved.getBoolean("checkOnly");
        scanPending = saved != null && saved.getBoolean("scanPending");
        scanMinimum = saved == null ? 2.0 : saved.getDouble("scanMinimum", 2.0);
        app = (IglaApp) getApplication();
        compact = getResources().getConfiguration().screenHeightDp < 640;
        LinearLayout root = box(true);
        root.setBackgroundColor(BG);
        int pad = dp(16);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(pad + insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    pad + insets.getSystemWindowInsetRight(), dp(8) + insets.getSystemWindowInsetBottom());
            return insets;
        });
        LinearLayout toolbar = box(false);
        boolean narrow = getResources().getConfiguration().screenWidthDp < 360;
        TextView brand = text(narrow ? "igLA" : "igLA VPN", 20, INK, true);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        android.graphics.drawable.Drawable logo = getDrawable(R.drawable.ic_igla);
        logo.setBounds(0, 0, dp(34), dp(34));
        brand.setCompoundDrawables(logo, null, null, null);
        brand.setCompoundDrawablePadding(dp(5));
        flex(toolbar, brand);
        Button journal = button("Журнал", MUTED, BG);
        journal.setOnClickListener(v -> new AlertDialog.Builder(this).setTitle(R.string.journal)
                .setMessage(app.journal()).setPositiveButton("Закрыть", null)
                .setNeutralButton("Очистить", (dialog, which) -> app.clearJournal()).show());
        toolbar.addView(journal);
        load = button("＋ Импорт", MINT, 0xff163733);
        load.setOnClickListener(v -> showImport());
        toolbar.addView(load);
        root.addView(toolbar, -1, dp(compact ? 54 : 62));

        servers = new ListView(this);
        servers.setDivider(null);
        servers.setItemsCanFocus(true);
        servers.setVerticalScrollBarEnabled(false);
        servers.setSelector(android.R.color.transparent);
        servers.addHeaderView(header(), null, false);
        adapter = new ServerList();
        servers.setAdapter(adapter);
        servers.setOnItemClickListener((parent, view, position, id) -> {
            if (canChoose() && position > 0) app.select(adapter.indices.get(position - 1));
        });
        root.addView(servers, new LinearLayout.LayoutParams(-1, 0, 1));

        LinearLayout dock = box(true);
        dock.setPadding(0, dp(10), 0, 0);
        summary = text("", 14, INK, true);
        report = text("", 13, MUTED, false);
        report.setSingleLine(false);
        report.setMaxLines(2);
        dock.addView(summary);
        dock.addView(report);
        check = button("Проверить сервер", BLUE, PANEL);
        check.setOnClickListener(v -> {
            if (app.state == State.IDLE && !app.profiles.isEmpty()) {
                startSelected();
            } else if (app.state == State.ACTIVE) {
                if (app.selected != app.active) startSelected();
                else startService(new Intent(this, TunnelService.class).setAction(TunnelService.SPEED));
            }
        });
        dock.addView(check, -1, dp(42));
        LinearLayout listActions = box(false);
        scan = button("Очистить список", BLUE, PANEL);
        scan.setOnClickListener(v -> { if (app.state == State.SCANNING) disconnect(); else showScan(); });
        export = button("Экспорт", MINT, PANEL);
        export.setOnClickListener(v -> showExport());
        flex(listActions, scan);
        Space space = new Space(this);
        listActions.addView(space, dp(8), 1);
        flex(listActions, export);
        dock.addView(listActions, -1, dp(46));
        LinearLayout actions = box(false);
        actions.setPadding(0, dp(10), 0, 0);
        toggle = button("", BG, MINT);
        toggle.setTextSize(16);
        toggle.setMinHeight(dp(50));
        toggle.setOnClickListener(v -> primaryAction());
        flex(actions, toggle);
        stop = button("Отключить", PEACH, PANEL);
        stop.setOnClickListener(v -> disconnect());
        LinearLayout.LayoutParams gap = new LinearLayout.LayoutParams(-2, dp(50));
        gap.leftMargin = dp(8);
        actions.addView(stop, gap);
        dock.addView(actions);
        root.addView(dock);
        setContentView(root);
    }

    private View header() {
        LinearLayout header = box(true);
        FrameLayout card = new FrameLayout(this);
        landscape = new Landscape(this);
        card.addView(landscape, -1, -1);
        LinearLayout labels = box(true);
        labels.setPadding(dp(18), dp(compact ? 10 : 16), dp(20), dp(10));
        badge = text("", 12, BLUE, true);
        badge.setLetterSpacing(.08f);
        labels.addView(badge);
        status = text("", compact ? 20 : 22, INK, true);
        status.setPadding(0, dp(compact ? 6 : 12), 0, dp(4));
        labels.addView(status);
        heroName = text("", 14, MUTED, false);
        labels.addView(heroName);
        card.addView(labels, -1, -2);
        card.setMinimumHeight(dp(compact ? 104 : 130));
        header.addView(card, -1, -2);
        LinearLayout bar = box(false);
        bar.setPadding(0, dp(compact ? 6 : 12), 0, dp(6));
        count = text("", 18, INK, true);
        flex(bar, count);
        auto = button("Автоподбор", BLUE, PANEL);
        auto.setOnClickListener(v -> {
            if (app.checking) { app.cancelChecks(); app.refresh(); }
            else app.check(true);
        });
        bar.addView(auto);
        header.addView(bar);
        engineChoice=button("Ядро: Авто",BLUE,PANEL);
        engineChoice.setVisibility(app.engines.dual()?View.VISIBLE:View.GONE);
        engineChoice.setOnClickListener(v->showEngineChoice());
        header.addView(engineChoice,-1,dp(42));
        filter = field("Поиск по названию или протоколу");
        filter.setOnEditorActionListener((v, action, event) -> {
            filter.clearFocus();
            getSystemService(android.view.inputmethod.InputMethodManager.class)
                    .hideSoftInputFromWindow(filter.getWindowToken(), 0);
            return true;
        });
        filter.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            public void onTextChanged(CharSequence s, int start, int before, int count) {}
            public void afterTextChanged(Editable s) { adapter.rebuild(); }
        });
        header.addView(filter, -1, dp(44));
        header.setPadding(0, 0, 0, dp(6));
        return header;
    }

    private void showImport() {
        EditText input = field(getString(R.string.server_hint));
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        LinearLayout wrap = box(true);
        wrap.setPadding(dp(20), dp(12), dp(20), 0);
        wrap.addView(input, -1, -2);
        new AlertDialog.Builder(this).setTitle("Импорт серверов")
                .setMessage("Вставьте HTTPS-ссылку, профиль или Base64. Новый список заменит текущий.")
                .setView(wrap).setNegativeButton("Отмена", null)
                .setPositiveButton(R.string.import_servers, (d, which) -> {
                    String value = input.getText().toString().trim();
                    if (!value.isEmpty() && app.state == State.IDLE) app.importServers(value);
                }).show();
    }

    private void showEngineChoice() {
        if(!canChoose() || app.checking) return;
        String[] modes={EngineManager.AUTO,EngineManager.XRAY,EngineManager.SING};
        int chosen=java.util.Arrays.asList(modes).indexOf(app.engines.mode());
        new AlertDialog.Builder(this).setTitle("Приоритет ядра")
            .setSingleChoiceItems(modes,chosen,(d,i)->{
                if(canChoose()) { app.engines.mode(modes[i]); app.refresh(); }
                d.dismiss();
            }).setNeutralButton("Версии",(d,w)->new AlertDialog.Builder(this)
                .setTitle("Движки").setMessage(app.engines.versions()).setPositiveButton("Закрыть",null).show())
            .setNegativeButton("Отмена",null).show();
    }

    private void showScan() {
        if (app.state != State.IDLE || app.checking || app.profiles.isEmpty()) return;
        EditText threshold = field("Мбит/с");
        threshold.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL);
        threshold.setText(String.valueOf(scanMinimum));
        long mib = (app.profiles.size()+1L)/2L * (app.engines.dual()?2:1);
        AlertDialog d = new AlertDialog.Builder(this).setTitle("Проверить и очистить все серверы")
                .setMessage("Последовательно проверим " + app.profiles.size() + " профилей. Медленные и недоступные перепроверим; непроверенные сохраним. До " + mib
                        + " МиБ тестовых данных плюс служебный трафик. VPN будет переподключаться; возможен обычный интернет между тестами. "
                        + "Xray и sing-box: скорость через TUN. Для Xray нужен igLA TUN Speed. Проверяются все совместимые ядра."
                        + "\nМинимальная скорость загрузки, Мбит/с:")
                .setView(threshold).setNegativeButton("Отмена", null).setPositiveButton("Проверить все", null).create();
        d.setOnShowListener(ignored -> d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            double value;
            try { value=Double.parseDouble(threshold.getText().toString().trim().replace(',','.')); }
            catch (NumberFormatException e) { value=-1; }
            if (!Double.isFinite(value) || value<0.1 || value>1000) { threshold.setError("От 0,1 до 1000"); return; }
            if (app.state != State.IDLE) { d.dismiss(); return; }
            scanMinimum=value; scanPending=true; checkOnly=false;
            app.cancelChecks(); app.scanResults.clear();
            d.dismiss(); requestVpn();
        }));
        d.show();
    }

    private void showExport() {
        if (app.state != State.IDLE && app.state != State.ACTIVE) return;
        AlertDialog.Builder d = new AlertDialog.Builder(this).setTitle("Экспорт конфигураций")
                .setMessage("TXT содержит исходные ссылки текущего списка (" + app.profiles.size()
                        + "), включая пароли и ключи. Храните файл в безопасном месте.")
                .setNegativeButton("Отмена", null);
        if (!app.profiles.isEmpty()) d.setPositiveButton("Сохранить TXT", (dialog, which) -> {
            app.pendingExport=app.exportProfiles();
            Intent intent=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("text/plain").putExtra(Intent.EXTRA_TITLE, "igla-vpn-configs.txt");
            try { startActivityForResult(intent, EXPORT); }
            catch (RuntimeException e) { app.pendingExport=null; Toast.makeText(this,"Не удалось открыть сохранение",Toast.LENGTH_SHORT).show(); }
        });
        if (app.state == State.IDLE && app.hasBackup()) d.setNeutralButton("Восстановить список", (dialog, which) ->
                new AlertDialog.Builder(this).setTitle("Вернуть список до очистки?")
                        .setMessage("Текущий список будет заменён резервной копией.")
                        .setNegativeButton("Отмена",null).setPositiveButton("Восстановить",(a,b)->app.restoreBackup()).show());
        d.show();
    }

    private void saveExport(Intent data) {
        String snapshot=app.pendingExport; app.pendingExport=null;
        if (data==null || data.getData()==null || snapshot==null) return;
        android.net.Uri uri=data.getData();
        new Thread(() -> {
            boolean ok=false;
            try (java.io.OutputStream out=getContentResolver().openOutputStream(uri,"wt")) {
                if (out==null) throw new java.io.IOException("output unavailable");
                out.write(snapshot.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                ok=true;
            } catch (Exception ignored) { }
            final boolean success=ok;
            runOnUiThread(() -> Toast.makeText(this, success ? "Конфигурации сохранены" : "Не удалось сохранить файл",Toast.LENGTH_LONG).show());
        },"config-export").start();
    }

    private boolean canChoose() { return app.state == State.IDLE || app.state == State.ACTIVE; }

    @Override protected void onSaveInstanceState(Bundle out) {
        out.putBoolean("checkOnly", checkOnly);
        out.putBoolean("scanPending", scanPending);
        out.putDouble("scanMinimum", scanMinimum);
        super.onSaveInstanceState(out);
    }

    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        app.listener = this::render;
        render();
    }

    @Override protected void onPause() {
        resumed = false;
        app.listener = null;
        super.onPause();
    }

    private String name(int index) { return adapter.names.get(index); }

    private void render() {
        if (displayed != app.profiles) {
            displayed = app.profiles;
            adapter.names.clear();
            for (Profile p : displayed) {
                String full = XrayConfig.label(p);
                int separator = full.indexOf("  ·  ");
                adapter.names.add(separator < 0 ? full : full.substring(separator + 5));
            }
            filter.setText("");
            adapter.rebuild();
        }
        boolean connected = app.active >= 0;
        boolean idle = app.state == State.IDLE;
        boolean empty = displayed.isEmpty();
        boolean same = connected && app.selected == app.active;
        boolean stopping = app.state == State.STOPPING;
        boolean canStop = connected || app.state == State.STARTING;
        landscape.setActive(connected);
        badge.setText(connected ? "●  VPN ВКЛЮЧЁН" : "○  igLA  /  " + BuildConfig.VERSION_NAME);
        badge.setTextColor(connected ? MINT : BLUE);
        status.setText(idle ? "VPN отключён" : app.state == State.ACTIVE
                ? app.detail.replace("VPN включён · ", "") : app.detail);
        heroName.setText(connected ? name(app.active) : empty ? "Добавьте подписку или профиль" : name(app.selected));
        boolean speedAvailable = connected;
        check.setText(speedAvailable ? (!same ? "Переключить и измерить"
                : app.speedChecking ? "Измерение…" : "Проверить скорость") : "Подключить и измерить");
        check.setEnabled((idle && !empty && !app.checking)
                || (app.state == State.ACTIVE && (!same || !app.speedChecking)));
        check.setAlpha(check.isEnabled() ? 1 : .5f);
        scan.setText(app.state == State.SCANNING ? "Отменить проверку" : "Очистить список");
        scan.setEnabled(app.state == State.SCANNING || (idle && !empty && !app.checking));
        scan.setAlpha(scan.isEnabled() ? 1 : .5f);
        export.setEnabled((idle || app.state == State.ACTIVE) && (!empty || app.hasBackup()));
        export.setAlpha(export.isEnabled() ? 1 : .5f);
        load.setEnabled(idle);
        load.setAlpha(idle ? 1 : .45f);
        servers.setEnabled(canChoose());
        filter.setVisibility(displayed.size() < 4 ? View.GONE : View.VISIBLE);
        auto.setVisibility(app.engines.supportsProbe() ? View.VISIBLE : View.GONE);
        auto.setEnabled(canChoose() && !empty && !(app.engines.dual() && connected && !app.activeHostTun));
        engineChoice.setText("Ядро: "+app.engines.mode()+(connected?" · "+app.activeEngine:""));
        engineChoice.setEnabled(canChoose() && !app.checking);
        auto.setAlpha(auto.isEnabled() ? 1 : .5f);
        auto.setText(app.checking ? "Отменить" : "Автоподбор");
        String prefix = same ? "Активен" : "Выбран";
        summary.setText(empty ? "Список серверов пуст" : prefix + " #" + (app.selected + 1) + "  ·  " + name(app.selected));
        report.setText(!app.report.isEmpty() ? app.report : idle ? app.detail
                : connected && !same && canChoose() ? "Активен · " + name(app.active) : app.detail);
        report.setVisibility(app.report.isEmpty() && idle && app.detail.equals("VPN отключён")
                ? View.GONE : View.VISIBLE);
        report.setTextColor(app.unconfirmed ? PEACH : MUTED);
        toggle.setText(stopping ? "Отключение…" : app.state == State.SCANNING || app.checking ? "Отменить проверку"
                : empty ? "Добавить сервер" : same || app.state == State.STARTING ? getString(R.string.disconnect)
                : connected ? "Переключить" : getString(R.string.connect));
        toggle.setEnabled(!stopping && (canChoose() || app.state == State.STARTING || app.state == State.SCANNING));
        toggle.setAlpha(toggle.isEnabled() ? 1 : .55f);
        stop.setVisibility(canStop && (!same || app.checking) && connected ? View.VISIBLE : View.GONE);
        stop.setEnabled(!stopping);
        adapter.notifyDataSetChanged();
        if (app.ready && resumed && canChoose()) startSelected();
    }

    private void primaryAction() {
        if (app.state == State.SCANNING) disconnect();
        else if (app.checking) { app.cancelChecks(); app.refresh(); }
        else if (app.profiles.isEmpty()) showImport();
        else if (app.state == State.STARTING || app.selected == app.active) disconnect();
        else startSelected();
    }

    private void startSelected() {
        scanPending = false;
        checkOnly = false;
        app.cancelChecks();
        if (app.state == State.ACTIVE) {
            app.update(State.SWITCHING, "Проверка нового сервера…");
            try {
                startService(new Intent(this, TunnelService.class).setAction(TunnelService.SWITCH));
            } catch (RuntimeException e) {
                app.error("Не удалось сменить сервер");
                app.update(State.ACTIVE, "Прежний сервер активен");
            }
        } else requestVpn();
    }

    private final class ServerList extends BaseAdapter {
        final List<Integer> indices = new ArrayList<>();
        final List<String> names = new ArrayList<>();

        void rebuild() {
            String query = filter.getText().toString().trim().toLowerCase(Locale.ROOT);
            indices.clear();
            for (int i = 0; i < names.size(); i++) {
                if (names.get(i).toLowerCase(Locale.ROOT).contains(query)
                        || displayed.get(i).protocol.contains(query)) indices.add(i);
            }
            count.setText(getString(R.string.count, indices.size()));
            notifyDataSetChanged();
        }

        public int getCount() { return indices.size(); }
        public Profile getItem(int position) { return displayed.get(indices.get(position)); }
        public long getItemId(int position) { return indices.get(position); }
        public View getView(int position, View recycled, ViewGroup parent) {
            Row row = recycled == null ? new Row() : (Row) recycled.getTag();
            int i = indices.get(position);
            row.bind(i);
            return row.outer;
        }
    }

    private final class Row {
        final LinearLayout outer = box(true), card = box(false);
        final TextView number = text("", 13, BLUE, true), title = text("", 16, INK, true),
                subtitle = text("", 12, MUTED, false), selection = text("", 19, MINT, true);

        Row() {
            outer.setTag(this);
            outer.setPadding(0, dp(4), 0, dp(4));
            outer.addView(card, -1, -2);
            card.setPadding(dp(12), dp(12), dp(14), dp(12));
            number.setGravity(Gravity.CENTER);
            card.addView(number, dp(40), dp(40));
            LinearLayout info = box(true);
            info.setPadding(dp(12), 0, dp(6), 0);
            info.addView(title);
            info.addView(subtitle);
            flex(card, info);
            card.addView(selection);
        }

        void bind(int index) {
            boolean chosen = index == app.selected, active = index == app.active;
            card.setBackground(shape(chosen ? 0xff142f35 : PANEL, 17, chosen ? MINT : 0));
            number.setBackground(shape(active ? 0xff20534e : 0xff203451, 12, 0));
            number.setTextColor(active ? MINT : BLUE);
            number.setText(getString(R.string.number, index + 1));
            title.setText(name(index));
            Long ms = app.latency.get(index);
            String delay = ms == null ? "" : ms < 0 ? "  ·  нет ответа" : "  ·  " + ms + " мс";
            ScanPolicy.Result measured=app.scanResults.get(index);
            if (measured != null) {
                delay += measured.mbps > 0 ? " · " + TunTraffic.speedLabel(measured.mbps)
                        : measured.verdict == ScanPolicy.Verdict.UNKNOWN ? " · не подтверждён" : " · не работает";
            }
            subtitle.setText(getString(R.string.description, displayed.get(index).protocol.toUpperCase(Locale.ROOT),
                    active ? "  ·  активен" : "", delay));
            subtitle.setTextColor(active ? MINT : ms != null && ms < 0 ? PEACH : MUTED);
            selection.setText(chosen ? "◉" : active ? "●" : "○");
            selection.setTextColor(chosen || active ? MINT : MUTED);
        }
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
        if (request == EXPORT) {
            if (result == RESULT_OK) saveExport(data);
            else app.pendingExport=null;
            return;
        }
        if (request == VPN && app.state == State.PERMISSION) {
            if (result == RESULT_OK) connect();
            else { scanPending=false; checkOnly=false; app.fail("Разрешение VPN не получено"); }
        }
    }

    private void connect() {
        boolean batch=scanPending;
        scanPending=false;
        app.update(batch ? State.SCANNING : State.STARTING, batch ? "Подготовка проверки списка…" : "Проверка сервера…");
        try {
            startForegroundService(new Intent(this, TunnelService.class)
                    .setAction(batch ? TunnelService.SCAN : checkOnly ? TunnelService.CHECK : TunnelService.CONNECT)
                    .putExtra("minimum",scanMinimum));
            checkOnly = false;
        } catch (RuntimeException e) {
            app.fail("Не удалось запустить VPN · " + e.getClass().getSimpleName());
        }
    }

    private void disconnect() {
        app.cancelChecks();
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
