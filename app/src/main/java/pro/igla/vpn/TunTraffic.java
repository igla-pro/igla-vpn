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
    private final Context context;
    private final BooleanSupplier cancelled;

    TunTraffic(Context context, BooleanSupplier cancelled) {
        this.context=context;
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
            boolean fixture=BuildConfig.SINGLE_APK_TUN && BuildConfig.QA_PROXY_FIXTURE;
            HttpURLConnection c = connection(n, fixture?"https://198.51.100.42/check":url);
            try {
                if(fixture) ((javax.net.ssl.HttpsURLConnection)c).setSSLSocketFactory(qaTls());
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
        if(BuildConfig.SINGLE_APK_TUN && BuildConfig.QA_PROXY_FIXTURE)
            return pro.igla.tunspeed.TunDownload.download(context,bytes,cancelled,new String[]{"https://198.51.100.42/100MB.bin"},qaTls());
        return pro.igla.tunspeed.TunDownload.download(context,bytes,cancelled);
    }

    private javax.net.ssl.SSLSocketFactory qaTls() throws Exception {
            java.security.KeyStore ks=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
            ks.load(null,null);
            try(InputStream in=context.getAssets().open("qa-tun.crt")) {
                ks.setCertificateEntry("fixture",java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in));
            }
            javax.net.ssl.TrustManagerFactory tm=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
            tm.init(ks);
            javax.net.ssl.SSLContext ssl=javax.net.ssl.SSLContext.getInstance("TLS");
            ssl.init(null,tm.getTrustManagers(),null);
            return ssl.getSocketFactory();
    }

    static double mbps(long bytes, long millis) {
        if (bytes <= 0 || millis <= 0) throw new IllegalArgumentException("invalid sample");
        return bytes * 8.0 / millis / 1000.0;
    }

    static String speedLabel(double mbps) {
        return String.format(Locale.ROOT, "%.2f Мбит/с", mbps);
    }
}
