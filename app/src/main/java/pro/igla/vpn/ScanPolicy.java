package pro.igla.vpn;

import java.util.List;

/** Filtering is distinct from proving a server is dead. Preserve untested profiles and infrastructure failures; back up removals. */
final class ScanPolicy {
    static final long DEFAULT_MAX_PING_MS=3000;
    enum Verdict { GOOD, SLOW, HIGH_PING, FAILED, UNKNOWN, TIMEOUT }
    static final class Result {
        final Verdict verdict;
        final long ms;
        final double mbps;
        final String note;
        final boolean measurementCompleted;
        final long downloadedBytes;
        Result(Verdict verdict, long ms, double mbps, String note) {
            this(verdict,ms,mbps,note,false);
        }
        Result(Verdict verdict, long ms, double mbps, String note, boolean measurementCompleted) {
            this(verdict,ms,mbps,note,measurementCompleted,0);
        }
        Result(Verdict verdict,long ms,double mbps,String note,boolean measurementCompleted,long downloadedBytes){
            if(downloadedBytes<0)throw new IllegalArgumentException("Negative payload");
            this.downloadedBytes=downloadedBytes;
            this.verdict = verdict;
            this.ms = ms;
            this.mbps = mbps;
            this.note = note;
            this.measurementCompleted=measurementCompleted;
        }
        boolean byeDpiUsed(){return note.startsWith("VPN + ByeDPI");}
        Result withByeDpi(){
            if(byeDpiUsed())return this;
            return new Result(verdict,ms,mbps,"VPN + ByeDPI · "+note,measurementCompleted,downloadedBytes);
        }
        boolean udpOnly(){return note.startsWith("VPN · только vpn")||note.startsWith("VPN · UDP через VPN")||note.startsWith("VPN · UDP без ByeDPI");}
        Result withoutByeDpi(boolean udp){return new Result(verdict,ms,mbps,(udp?"VPN · только vpn · ":"VPN · без ByeDPI · ")+note,measurementCompleted,downloadedBytes);}
        // A completed failed chain is unsuitable in the requested mode, not proof of ordinary VPN failure.
        Result safeCombined(){
            if(ms<0&&(verdict==Verdict.FAILED||measurementCompleted))return new Result(Verdict.FAILED,-1,-1,note,true,downloadedBytes).withByeDpi();
            if(ms<0||verdict==Verdict.TIMEOUT)return new Result(Verdict.UNKNOWN,ms,mbps,note,false,downloadedBytes).withByeDpi();
            return withByeDpi();
        }
        Result withBytes(long bytes){return new Result(verdict,ms,mbps,note,measurementCompleted,bytes);}
        boolean bad() { return verdict == Verdict.SLOW || verdict == Verdict.HIGH_PING || verdict == Verdict.FAILED || verdict == Verdict.TIMEOUT; }
        // A completed unsuccessful network measurement fails the user's filter,
        // even though it does not prove that the remote server itself is dead.
        boolean speedUnmeasured() { return (verdict==Verdict.UNKNOWN||verdict==Verdict.GOOD) && ms>=0 && !(mbps>0); }
        boolean unsuitable() { return (bad() && !(verdict==Verdict.TIMEOUT && ms>=0)) || (verdict==Verdict.UNKNOWN && measurementCompleted && ms<0); }
        boolean noConnection() { return ms<0 && (verdict==Verdict.FAILED || (verdict==Verdict.UNKNOWN && measurementCompleted)); }
    }
    static final String LOCAL_NETWORK_ERROR="Локальная ошибка сети";
    static final String STRATEGY_FAILED="Стратегия не прошла проверку";
    static final String ORDINARY_UNVERIFIED="Обычный VPN не удалось проверить";
    static final String TUN_DNS_ERROR="Ошибка DNS в TUN";
    static boolean tunDnsFailure(String detail){
        return detail!=null&&detail.contains("ошибка DNS")&&detail.contains("HTTPS по IP работает");
    }
    static String displayError(Result r){
        if(r.ms<0&&r.note.contains(ByeDpiPresets.MISSING_SNI))return ByeDpiPresets.MISSING_SNI;
        if(r.ms<0&&(r.note.contains(TUN_DNS_ERROR)||tunDnsFailure(r.note)))return TUN_DNS_ERROR;
        if(r.ms<0&&r.note.contains(LOCAL_NETWORK_ERROR))return LOCAL_NETWORK_ERROR;
        if(r.ms<0&&r.note.contains(STRATEGY_FAILED))return STRATEGY_FAILED;
        if(r.ms<0&&r.note.contains(ORDINARY_UNVERIFIED))return ORDINARY_UNVERIFIED;
        if(r.speedUnmeasured()||(r.verdict==Verdict.TIMEOUT&&r.ms>=0))return "";
        switch(r.verdict){
            case GOOD:return "";
            case SLOW:return "Низкая скорость";
            case HIGH_PING:return "Высокий HTTPS-пинг";
            case FAILED:return "Нет соединения";
            case TIMEOUT:return r.ms<0?"Тайм-аут HTTPS":"Тайм-аут измерения скорости";
            default:
                if(r.noConnection())return "Нет соединения";
                if(r.ms>=0)return "Скорость не измерена";
                return r.note.contains("Нет совместимого ядра")?"Несовместимая конфигурация":"Связь не подтверждена";
        }
    }
    static Result timeout(long ms,String phase){return new Result(Verdict.TIMEOUT,ms,-1,"Тайм-аут · "+phase,false);}
    static boolean timedOut(Throwable e){return e instanceof java.net.SocketTimeoutException||"тайм-аут".equals(Checks.reason(e));}
    static boolean timedOut(Checks.Result r){return r.ms<0&&r.errors.contains("тайм-аут");}
    static boolean needsTunConfirmation(Result r) {
        return r.ms<0 && r.unsuitable();
    }
    static Result confirmTunFailure(Result first,Result second) {
        if(!needsTunConfirmation(first))return first;
        // A successful HTTPS measurement (including a failed speed test)
        // takes precedence over the earlier connectivity failure.
        if(second.ms>=0||second.verdict==Verdict.TIMEOUT)return second;
        if(needsTunConfirmation(second))
            return new Result(Verdict.UNKNOWN,-1,-1,second.note+" · повторная проверка не прошла",true);
        // Do not infer a remote failure from incomplete/local infrastructure errors.
        return new Result(Verdict.UNKNOWN,-1,-1,second.note,false);
    }
    // HTTPS response latency via the selected engine, not ICMP to the endpoint.
    // null means the profile may proceed to the download phase.
    static Result ping(long ms,long maximum) {
        if(ms<0) return new Result(Verdict.FAILED,-1,-1,"Нет ответа");
        if(ms>maximum) return new Result(Verdict.HIGH_PING,ms,-1,"Высокая задержка");
        return null;
    }
    static Result speed(long ms, double mbps, double threshold, String route) {
        if (!Double.isFinite(mbps) || mbps <= 0)
            return new Result(ms>=0?Verdict.GOOD:Verdict.UNKNOWN, ms, -1, route);
        return new Result(mbps >= threshold ? Verdict.GOOD : Verdict.SLOW, ms, mbps, route);
    }
    static Result combine(Result a, Result b) {
        if (a.verdict == Verdict.GOOD) return a;
        if (b.verdict == Verdict.GOOD) return b;
        if (a.bad() && b.bad()) return b;
        return new Result(Verdict.UNKNOWN, Math.max(a.ms,b.ms), -1, "Результат не подтверждён");
    }
    static boolean mayPrune(List<Result> results, int expected) {
        if (results.size() != expected) return false;
        boolean good=false, unknown=false, bad=false;
        for(Result r:results) {
            good|=r.verdict==Verdict.GOOD;
            unknown|=r.verdict==Verdict.UNKNOWN;
            bad|=r.bad();
        }
        // A fully confirmed bad list can be removed; a backup is persisted.
        // If there is no good result and some measurements are unknown, keep the list.
        return bad && (good || !unknown);
    }
    static String serialize(List<Profile> profiles) {
        StringBuilder out = new StringBuilder();
        for (Profile p : profiles) out.append(p.raw).append('\n');
        return out.toString();
    }
}
