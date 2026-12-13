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

    // Never publish native messages. They may include a URI, key or server address.
    static String reason(Throwable e) {
        if (e instanceof XrayConfig.InvalidProfile) return e.getMessage();
        if (e instanceof LinkageError) return "библиотека VPN недоступна";
        String m = String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT);
        if (m.contains("no such host") || m.contains("lookup ") || m.contains("dns")) return "ошибка DNS";
        if (m.contains("deadline") || m.contains("timeout") || m.contains("timed out")) return "тайм-аут";
        if (m.contains("refused")) return "соединение отклонено";
        if (m.contains("unreachable") || m.contains("no route")) return "сеть недоступна";
        if (m.contains("reset by peer")) return "сервер сбросил соединение";
        if (m.contains("certificate") || m.contains("x509")) return "ошибка сертификата TLS";
        if (m.contains("handshake") || m.contains("tls")) return "ошибка TLS";
        if (m.contains("invalid status")) return "неожиданный HTTP-ответ";
        if (m.contains("password") || m.contains("authentication")) return "ошибка авторизации";
        if (m.contains("config") || m.contains("invalid") || m.contains("failed to build"))
            return "ядро отклонило параметры профиля";
        if (m.contains("eof") || m.contains("closed")) return "соединение закрыто";
        return "нет ответа (" + e.getClass().getSimpleName() + ")";
    }

    static Result run(Request request, BooleanSupplier cancelled) {
        return runUrls(request, cancelled, "https://www.gstatic.com/generate_204",
                "https://www.cloudflare.com/cdn-cgi/trace");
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
                errors.append(url.contains("cloudflare") ? "Cloudflare · " : "Google · ").append(reason(e));
            }
        }
        return new Result(-1, errors.toString(), true);
    }
}
