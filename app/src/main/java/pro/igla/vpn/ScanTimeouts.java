package pro.igla.vpn;

/** Independent limits for HTTPS and speed, in seconds; no whole-server deadline. */
final class ScanTimeouts {
    static final ScanTimeouts DEFAULT=new ScanTimeouts(10,10);
    final int https,speed;
    ScanTimeouts(int https,int speed){
        if(https<1||https>60||speed<1||speed>60)
            throw new IllegalArgumentException("HTTPS и скорость: 1–60 с");
        this.https=https;this.speed=speed;
    }
    boolean same(ScanTimeouts other){return other!=null&&https==other.https&&speed==other.speed;}
    static long deadline(long ms){return android.os.SystemClock.elapsedRealtime()+ms;}
    static boolean expired(long deadline){return android.os.SystemClock.elapsedRealtime()>=deadline;}
}
