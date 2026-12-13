package pro.igla.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.util.Locale;
import java.util.function.BooleanSupplier;

/** Real app-UID traffic, explicitly bound to the current VPN network. No direct fallback. */
final class TunTraffic {
    private static final String SPEED_URL = "https://fsn1-speed.hetzner.com/100MB.bin";
    static final int AUTO_BYTES = 256 * 1024;
    static final int MANUAL_BYTES = 1024 * 1024;
    private final ConnectivityManager cm;
    private final BooleanSupplier cancelled;

    TunTraffic(Context context, BooleanSupplier cancelled) {
        cm = context.getSystemService(ConnectivityManager.class);
        this.cancelled = cancelled;
    }

    private Network vpn() throws IOException {
        Network active = cm.getActiveNetwork();
        NetworkCapabilities caps = active == null ? null : cm.getNetworkCapabilities(active);
        if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("TUN default network unavailable");
        return active;
    }

    private Network awaitVpn() throws Exception {
        long end = SystemClock.elapsedRealtime() + 3500;
        do {
            if (cancelled.getAsBoolean()) throw new IOException("cancelled");
            try { return vpn(); }
            catch (IOException unavailable) {
                if (SystemClock.elapsedRealtime() >= end) throw unavailable;
                Thread.sleep(150);
            }
        } while (true);
    }

    private void check(Network expected) throws IOException {
        if (cancelled.getAsBoolean()) throw new IOException("cancelled");
        if (!expected.equals(vpn())) throw new IOException("TUN network changed");
    }

    private HttpURLConnection connection(Network network, String url) throws IOException {
        check(network);
        HttpURLConnection c = (HttpURLConnection) network.openConnection(new URL(url), Proxy.NO_PROXY);
        c.setConnectTimeout(5000);
        c.setReadTimeout(5000);
        c.setUseCaches(false);
        c.setInstanceFollowRedirects(false);
        c.setRequestProperty("Accept-Encoding", "identity");
        c.setRequestProperty("Connection", "close");
        return c;
    }

    Checks.Result verify() {
        return Checks.runHttp200(url -> {
            Network n = awaitVpn();
            long start = SystemClock.elapsedRealtime();
            HttpURLConnection c = connection(n, url);
            try {
                if (c.getResponseCode() != 200) throw new IOException("invalid status");
                // Require at least one response byte, not merely HTTP headers.
                try (InputStream in = c.getInputStream()) {
                    if (in.read() < 0) throw new IOException("empty response");
                }
                check(n);
                return Math.max(1, SystemClock.elapsedRealtime() - start);
            } finally { c.disconnect(); }
        }, cancelled);
    }

    double download(int bytes) throws Exception {
        if (bytes <= 0 || bytes > MANUAL_BYTES) throw new IllegalArgumentException("sample size");
        Network n = awaitVpn();
        long start = SystemClock.elapsedRealtime();
        HttpURLConnection c = connection(n, SPEED_URL);
        c.setRequestProperty("Range", "bytes=0-" + (bytes - 1));
        try {
            // Fail closed rather than accidentally downloading the entire 100MB file.
            if (c.getResponseCode() != 206 ||
                    !("bytes 0-" + (bytes - 1) + "/100000000").equals(c.getHeaderField("Content-Range")) &&
                    !("bytes 0-" + (bytes - 1) + "/104857600").equals(c.getHeaderField("Content-Range")))
                throw new IOException("speed endpoint range unsupported");
            long bodyStart = SystemClock.elapsedRealtime();
            int total = 0;
            byte[] buffer = new byte[8192];
            try (InputStream in = c.getInputStream()) {
                while (total < bytes) {
                    check(n);
                    if (SystemClock.elapsedRealtime() - start > 12000) throw new IOException("speed timeout");
                    int count = in.read(buffer, 0, Math.min(buffer.length, bytes - total));
                    if (count < 0) throw new IOException("speed sample truncated");
                    total += count;
                }
            }
            check(n);
            return mbps(total, Math.max(1, SystemClock.elapsedRealtime() - bodyStart));
        } finally { c.disconnect(); }
    }

    static double mbps(long bytes, long millis) {
        if (bytes <= 0 || millis <= 0) throw new IllegalArgumentException("invalid sample");
        return bytes * 8.0 / millis / 1000.0;
    }

    static String speedLabel(double mbps) {
        return String.format(Locale.ROOT, "%.2f Мбит/с", mbps);
    }
}
