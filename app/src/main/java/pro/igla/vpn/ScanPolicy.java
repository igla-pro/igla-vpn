package pro.igla.vpn;

import java.util.List;

/** A failed measurement is not necessarily a failed VPN. Never prune untested
 * or uncertain profiles, or erase the entire list after a network outage. */
final class ScanPolicy {
    enum Verdict { GOOD, SLOW, FAILED, UNKNOWN }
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
        boolean bad() { return verdict == Verdict.SLOW || verdict == Verdict.FAILED; }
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
        for (Result r : results) if (r.verdict == Verdict.GOOD) return true;
        return false;
    }
    static String serialize(List<Profile> profiles) {
        StringBuilder out = new StringBuilder();
        for (Profile p : profiles) out.append(p.raw).append('\n');
        return out.toString();
    }
}
