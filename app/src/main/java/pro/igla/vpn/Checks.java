package pro.igla.vpn;

import java.util.Locale;
import java.util.function.BooleanSupplier;

final class Checks {
    interface Request { long measure(String url) throws Exception; }

    static final class Result {
        final long ms;
        final String errors;
        final boolean valid;

        Result(long ms, String errors, boolean valid) {
            this.ms = ms;
            this.errors = errors;
            this.valid = valid;
        }
    }

    // Only a completed set of quick transport failures merits one fresh
    // loopback/core session; never retry certificate/config/permission errors.
    static boolean retryFastPreflight(Result result,long remainingMs) {
        if(result.ms>=0||!result.valid||remainingMs<3000)return false;
        String[] errors=result.errors.split("\\n");
        if(errors.length!=3)return false;
        for(String error:errors) {
            if(!(error.endsWith(" · сервер сбросил соединение")||
                error.endsWith(" · соединение отклонено")||
                error.endsWith(" · соединение закрыто")||
                error.endsWith(" · соединение закрыто до получения ответа")))return false;
        }
        return true;
    }

    // Never publish native messages. They may include a URI, key or server address.
    static String reason(Throwable e) {
        if (e instanceof XrayConfig.InvalidProfile) return e.getMessage();
        if (e instanceof LinkageError) return "библиотека VPN недоступна";
        for (Throwable current = e, previous = null; current != null && current != previous;
                previous = current, current = current.getCause()) {
            if (current instanceof DnsttCarrier.Diagnostic) return current.getMessage();
            if (current instanceof pro.igla.tunspeed.SpeedEndpoints.HttpStatusFailure)
                return "HTTP "+((pro.igla.tunspeed.SpeedEndpoints.HttpStatusFailure)current).status;
            if (current instanceof pro.igla.tunspeed.TunDownload.DiagnosticFailure) continue;
            if (current instanceof java.net.UnknownHostException) return "ошибка DNS";
            if (current instanceof java.net.SocketTimeoutException) return "тайм-аут";
            if (current instanceof java.io.EOFException) return "соединение закрыто до получения ответа";
            String reason = classify(current.getMessage());
            if (reason != null) return reason;
            if (current.getCause() == e) break;
        }
        return "неизвестная ошибка ядра (" + e.getClass().getSimpleName() + ")";
    }

    // Keep infrastructure failures distinct from ordinary connection failures.
    static boolean isNetworkFailure(String reason) {
        String m=String.valueOf(reason).toLowerCase(Locale.ROOT);
        if(localNetworkFailure(m)) return false;
        return m.contains("тайм-аут") || m.contains("нет ответа") || m.contains("соединение закрыто")
                || m.contains("соединение отклонено") || m.contains("сервер сбросил соединение")
                || m.contains("ошибка dns") || m.contains("сеть недоступна")
                || m.contains("ошибка tls") || m.contains("ошибка сертификата tls")
                || m.contains("неожиданный http-ответ") || m.contains("ошибка авторизации/шифрования")
                || m.contains("ошибка маршрутизации/исходящего соединения");
    }

    static boolean localNetworkFailure(String reason) {
        String m=String.valueOf(reason).toLowerCase(Locale.ROOT);
        return m.contains("защита сокета") || m.contains("разрешение") || m.contains("permission")
                || m.contains("android отклонил") || m.contains("интерфейс")
                || m.contains("vpn-сеть недоступна") || m.contains("ядро не готово")
                || m.contains("библиотека vpn недоступна") || m.contains("ядро отклонило")
                || m.contains("нет совместимого ядра") || m.contains("некорректный формат")
                || m.contains("engine cleanup failed") || m.contains("обычная сеть недоступна")
                || m.contains("нет обычной сети") || m.contains("сеть изменилась")
                || m.contains("локальная ошибка сети")
                || m.contains("этот пресет требует доменное имя sni")
                || m.matches("(?s).*(?:dns ok=[0-9]+ fail=|protect fail=|bind/network fail=)[1-9][0-9]*.*");
    }

    // Only fixed, allowlisted categories may leave native messages.
    static String classify(String message) {
        String m = String.valueOf(message).toLowerCase(Locale.ROOT);
        if (m.contains("core underlying network unavailable") || m.contains("scan needs ordinary network"))
            return "обычная сеть недоступна";
        if (m.contains("scan network changed")) return "сеть изменилась";
        if (m.contains("preflight requires ordinary default network")) return "предварительная проверка: нет обычной сети или активен другой VPN";
        if (m.contains("vpn permission revoked")) return "разрешение VPN отозвано";
        if (m.contains("socket protection") || m.contains("protect socket") || m.contains("protect fd")) return "защита сокета VPN";
        if (m.contains("tun speed helper missing")) return "Установите APK igLA TUN Speed с той же подписью";
        if (m.contains("tun speed helper")) return "Служба измерения TUN недоступна";
        if (m.contains("tun default network unavailable") || m.contains("tun network changed")) return "TUN: VPN-сеть недоступна или изменилась";
        if (m.contains("speed endpoint range unsupported")) return "сервер измерения не поддерживает диапазон";
        if (m.contains("speed sample truncated") || m.contains("empty response")) return "неполный ответ";
        if (m.contains("no available network interface")) return "libbox: нет активного сетевого интерфейса";
        if (m.contains("operation not permitted") || m.contains("permission denied")) return "Android отклонил сетевую операцию";
        if (m.contains("no such host") || m.contains("lookup ") || m.contains("dns")) return "ошибка DNS";
        if (m.contains("deadline") || m.contains("timeout") || m.contains("timed out")) return "тайм-аут";
        if (m.contains("refused") || m.contains("failed to connect") || m.contains("unexpected response code for connect")) return "соединение отклонено";
        if (m.contains("unreachable") || m.contains("no route")) return "сеть недоступна";
        if (m.contains("reset by peer") || m.contains("connection reset")) return "сервер сбросил соединение";
        if (m.contains("certificate") || m.contains("x509")) return "ошибка сертификата TLS";
        if (m.contains("password") || m.contains("authentication") || m.contains("decrypt") || m.contains("bad key")) return "ошибка авторизации/шифрования";
        if (m.contains("handshake") || m.contains("tls")) return "ошибка TLS/рукопожатия";
        if (m.contains("http 403") || m.contains("http 429") || m.contains("http 5") || m.contains("invalid status")) return "неожиданный HTTP-ответ";
        if (m.contains("config") || m.contains("invalid") || m.contains("failed to build"))
            return "ядро отклонило параметры профиля";
        if (m.contains("eof") || m.contains("closed") || m.contains("broken pipe") || m.contains("unexpected end of stream")) return "соединение закрыто";
        if (m.contains("route connection") || m.contains("outbound")) return "ошибка маршрутизации/исходящего соединения";
        if (m.contains("wait for service")) return "ядро не готово";
        return null;
    }

    static Result run(Request request, BooleanSupplier cancelled) {
        return runUrls(request, cancelled, "https://www.google.com/robots.txt",
                "https://www.cloudflare.com/cdn-cgi/trace", "https://www.gstatic.com/generate_204");
    }

    // A normal HTTPS probe may also use the explicit no-content endpoint.
    static boolean validProbeStatus(String url,int code) {
        return url.equals("https://www.gstatic.com/generate_204") ? code==204 : code==200;
    }

    // libbox HTTPRequest.Execute accepts HTTP 200, not 204.
    static Result runHttp200(Request request, BooleanSupplier cancelled) {
        return runUrls(request, cancelled, "https://www.google.com/robots.txt",
                "https://www.cloudflare.com/cdn-cgi/trace");
    }

    private static Result runUrls(Request request, BooleanSupplier cancelled, String... urls) {
        StringBuilder errors = new StringBuilder();
        for (String url : urls) {
            if (cancelled.getAsBoolean()) break;
            try {
                long ms = request.measure(url);
                if (cancelled.getAsBoolean()) return new Result(-1, errors.toString(), true);
                if (ms >= 0) return new Result(ms, errors.toString(), true);
                throw new IllegalStateException();
            } catch (Exception e) {
                if (errors.length() > 0) errors.append("\n");
                errors.append(url.contains("cloudflare") ? "Cloudflare · " : url.contains("gstatic") ? "Gstatic · " : "Google · ").append(reason(e));
            }
        }
        return new Result(-1, errors.toString(), true);
    }
}
