package pro.igla.vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/** Pure selection policy. Network probes and process lifecycle are supplied by the caller. */
public final class ByeDpiStrategySelector {
    private ByeDpiStrategySelector() {}
    public static final class Result {
        public final String id;
        public final int passed, total;
        public final long latencyMs;
        public Result(String id, int passed, int total, long latencyMs) {
            if (id == null || id.trim().isEmpty() || total <= 0 || passed < 0 ||
                    passed > total || latencyMs < 0) throw new IllegalArgumentException("Invalid probe result");
            this.id = id; this.passed = passed; this.total = total; this.latencyMs = latencyMs;
        }
    }
    public static List<Result> rank(List<Result> results) {
        List<Result> ranked = new ArrayList<>(results);
        ranked.sort(Comparator.<Result>comparingDouble(r -> -(double) r.passed / r.total)
                .thenComparingLong(r -> r.latencyMs).thenComparing(r -> r.id));
        return Collections.unmodifiableList(ranked);
    }
    /** Never select a partially successful strategy automatically. */
    public static Result select(List<Result> results) {
        for (Result r : rank(results)) if (r.passed == r.total) return r;
        return null;
    }
}
