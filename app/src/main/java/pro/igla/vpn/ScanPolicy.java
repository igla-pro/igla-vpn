package pro.igla.vpn;

import java.util.List;

/** A failed measurement is not necessarily a failed VPN. Never prune untested
 * or uncertain profiles, or prune after an incomplete scan. Confirmed bad results are backed up. */
final class ScanPolicy {
    enum Verdict { GOOD, SLOW, HIGH_PING, FAILED, UNKNOWN }
    static final class Result {
        final Verdict verdict;
        final long ms;
        final double mbps;
        final String note;
        Result(Verdict verdict, long ms, double mbps, String note) {
            this.verdict = verdict;
            this.ms = ms;
            this.mbps = mbps;
            this.note = note;
        }
        boolean bad() { return verdict == Verdict.SLOW || verdict == Verdict.HIGH_PING || verdict == Verdict.FAILED; }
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
            return new Result(Verdict.UNKNOWN, ms, -1, "Скорость не измерена");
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
