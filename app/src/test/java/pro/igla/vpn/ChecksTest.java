package pro.igla.vpn;

import org.junit.Test;
import java.util.ArrayList;
import java.util.List;
import static org.junit.Assert.*;

public class ChecksTest {
    @Test public void connectionFailurePresentationDoesNotMaskInfrastructure() {
        assertTrue(Checks.isNetworkFailure("Google · тайм-аут"));
        assertTrue(Checks.isNetworkFailure("Cloudflare · сервер сбросил соединение"));
        assertTrue(Checks.isNetworkFailure("Google · соединение закрыто\nXray socket: DNS ok=3 fail=0, protect+bind ok=3 protect fail=0 bind/network fail=0"));
        assertFalse(Checks.isNetworkFailure("Google · тайм-аут\nXray socket: DNS ok=0 fail=1, protect+bind ok=0 protect fail=0 bind/network fail=0"));
        assertFalse(Checks.isNetworkFailure("библиотека VPN недоступна"));
        assertFalse(Checks.isNetworkFailure("нет совместимого ядра"));
        assertFalse(Checks.isNetworkFailure("защита сокета VPN · тайм-аут"));
    }
    @Test public void fallbackUsesDifferentHostAndRecordsLatency() {
        List<String> attempts = new ArrayList<>();
        Checks.Result result = Checks.run(url -> {
            attempts.add(url);
            if (attempts.size() == 1) throw new Exception("lookup secret failed");
            return 63;
        }, () -> false);
        assertEquals(2, attempts.size());
        assertNotEquals(java.net.URI.create(attempts.get(0)).getHost(), java.net.URI.create(attempts.get(1)).getHost());
        assertEquals(63, result.ms);
        assertTrue(result.errors.contains("DNS"));
        assertFalse(result.errors.contains("secret"));
    }

    @Test public void cancellationSkipsFallback() {
        List<String> attempts = new ArrayList<>();
        Checks.Result result = Checks.run(url -> {
            attempts.add(url);
            throw new Exception("context deadline exceeded");
        }, () -> !attempts.isEmpty());
        assertEquals(-1, result.ms);
        assertEquals(1, attempts.size());
        assertTrue(result.errors.contains("тайм-аут"));
    }

    @Test public void multipleFailuresNeverLogCredentials() {
        Checks.Result result = Checks.run(url -> {
            throw new Exception("ss://secret@host:443 connection refused");
        }, () -> false);
        assertEquals(-1, result.ms);
        assertTrue(result.errors.contains("Google"));
        assertTrue(result.errors.contains("Cloudflare"));
        assertFalse(result.errors.contains("secret"));
    }
    @Test public void cancelledSuccessfulRequestCannotConfirmConnection() {
        List<String> attempts = new ArrayList<>();
        Checks.Result result = Checks.run(url -> {
            attempts.add(url);
            return 10;
        }, () -> !attempts.isEmpty());
        assertEquals(-1, result.ms);
        assertEquals(1, attempts.size());
    }

    @Test public void http200ProbeUsesTwoDistinctHostsWithout204Endpoint() {
        List<String> attempts = new ArrayList<>();
        Checks.Result result = Checks.runHttp200(url -> {
            attempts.add(url);
            if (attempts.size() == 1) throw new Exception("timeout");
            return 19;
        }, () -> false);
        assertEquals(19, result.ms);
        assertEquals(2, attempts.size());
        assertFalse(attempts.get(0).contains("generate_204"));
        assertNotEquals(java.net.URI.create(attempts.get(0)).getHost(), java.net.URI.create(attempts.get(1)).getHost());
    }
    @Test public void onlyExplicitNoContentEndpointAccepts204() {
        assertTrue(Checks.validProbeStatus("https://www.gstatic.com/generate_204",204));
        assertFalse(Checks.validProbeStatus("https://www.gstatic.com/generate_204",200));
        assertFalse(Checks.validProbeStatus("https://www.google.com/robots.txt",204));
        assertTrue(Checks.validProbeStatus("https://www.google.com/robots.txt",200));
    }
    @Test public void nativeErrorsExposeOnlyKnownCategories() {
        assertEquals("защита сокета VPN", Checks.classify("secret socket protection failed"));
        assertEquals("ошибка авторизации/шифрования", Checks.classify("decrypt failed: private credential"));
        assertEquals("сервер сбросил соединение", Checks.classify("connection reset by peer: secret"));
        assertNull(Checks.classify("ss://private-credential@example.org"));
        assertFalse(Checks.reason(new Exception("private credential")).contains("private"));
        assertEquals("ошибка DNS", Checks.reason(new Exception("opaque", new Exception("lookup secret failed"))));
    }
    @Test public void unknownHostIsDnsEvenWithoutEnglishMessage() {
        assertEquals("ошибка DNS", Checks.reason(new java.net.UnknownHostException("private.example")));
        assertEquals("ошибка DNS", Checks.reason(new Exception(new java.net.UnknownHostException())));
    }
    @Test public void initialNetworkErrorsHaveSpecificCategories() {
        assertEquals("предварительная проверка: нет обычной сети или активен другой VPN",
                Checks.classify("preflight requires ordinary default network"));
        assertEquals("разрешение VPN отозвано", Checks.classify("VPN permission revoked"));
    }
    @org.junit.Test public void retryFastPreflightOnlyForTransientTransportFailures() {
        String reset="Google · сервер сбросил соединение\nCloudflare · сервер сбросил соединение\nGstatic · сервер сбросил соединение";
        org.junit.Assert.assertTrue(Checks.retryFastPreflight(new Checks.Result(-1,reset,true),5000));
        org.junit.Assert.assertFalse(Checks.retryFastPreflight(new Checks.Result(-1,reset,true),2999));
        org.junit.Assert.assertFalse(Checks.retryFastPreflight(new Checks.Result(100,reset,true),5000));
        org.junit.Assert.assertFalse(Checks.retryFastPreflight(new Checks.Result(-1,reset,false),5000));
        org.junit.Assert.assertFalse(Checks.retryFastPreflight(new Checks.Result(-1,reset.replace("Gstatic · сервер сбросил соединение","Gstatic · ошибка сертификата TLS"),true),5000));
        org.junit.Assert.assertFalse(Checks.retryFastPreflight(new Checks.Result(-1,reset+"\nprotect fail=1",true),5000));
    }
}
