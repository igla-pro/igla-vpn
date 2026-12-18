package pro.igla.vpn;

/** Pure run-cycle policy, independent of Android views and network state changes. */
final class RatMotionPolicy {
    static final long FRAME_MS=100L;
    private static final int[] BOB={0,-3,2,-2};
    private RatMotionPolicy(){}
    static boolean running(String state,boolean checking,boolean foreground){
        return foreground&&(checking||"STARTING".equals(state)||"SWITCHING".equals(state)||"SCANNING".equals(state));
    }
    static int frame(long elapsed){return (int)((Math.max(0,elapsed)/FRAME_MS)%BOB.length);}
    static int bob(int frame){return BOB[frame];}
}
