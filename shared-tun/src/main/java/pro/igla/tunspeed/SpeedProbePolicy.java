package pro.igla.tunspeed;

/** Shared batch speed policy, independent of native engines. */
public final class SpeedProbePolicy {
    public static final long BATCH_TARGET_MS=5000;
    public static final int BATCH_ROUNDS=3;
    public static final long BATCH_BUDGET_MS=BATCH_TARGET_MS*BATCH_ROUNDS;
    public static long batchBudget(long attemptMs){
        if(attemptMs<=0||attemptMs>60000)throw new IllegalArgumentException("Invalid speed attempt timeout");
        return attemptMs*BATCH_ROUNDS;
    }
    private SpeedProbePolicy() {}
    public static int attempts(int targetCount,boolean batch) {
        if(targetCount<1) throw new IllegalArgumentException("target count");
        return batch?BATCH_ROUNDS:targetCount;
    }
    public static long timeout(long remaining,long perTarget) {
        return Math.max(0,Math.min(remaining,perTarget));
    }
}
