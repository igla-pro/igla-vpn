package pro.igla.tunspeed;

/** Shared batch speed policy, independent of native engines. */
public final class SpeedProbePolicy {
    public static final long BATCH_BUDGET_MS=10000;
    public static final long BATCH_TARGET_MS=3000;
    public static final int BATCH_ROUNDS=3;
    private SpeedProbePolicy() {}
    public static int attempts(int targetCount,boolean batch) {
        if(targetCount<1) throw new IllegalArgumentException("target count");
        return batch?BATCH_ROUNDS:targetCount;
    }
    public static long timeout(long remaining,long perTarget) {
        return Math.max(0,Math.min(remaining,perTarget));
    }
}
