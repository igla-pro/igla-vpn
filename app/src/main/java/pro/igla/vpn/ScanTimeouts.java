package pro.igla.vpn;

/** Explicit batch-only time budgets in seconds; manual connections keep their own limits. */
final class ScanTimeouts {
    static final ScanTimeouts FAST=new ScanTimeouts(3,3,10), NORMAL=new ScanTimeouts(5,5,14);
    final int https,speed,total;
    ScanTimeouts(int https,int speed,int total){
        if(https<1||https>60||speed<1||speed>60||total<https+speed||total>120)
            throw new IllegalArgumentException("HTTPS и скорость: 1–60 с; общий лимит не меньше их суммы и не больше 120 с");
        this.https=https;this.speed=speed;this.total=total;
    }
    boolean same(ScanTimeouts o){return o!=null&&https==o.https&&speed==o.speed&&total==o.total;}
    static final class Budget {
        final ScanTimeouts limits;
        final long started=android.os.SystemClock.elapsedRealtime();
        Budget(ScanTimeouts limits){this.limits=limits;}
        long elapsed(){return android.os.SystemClock.elapsedRealtime()-started;}
        long remaining(){return Math.max(0,limits.total*1000L-elapsed());}
        boolean expired(){return remaining()<=0;}
        long phase(int seconds)throws java.net.SocketTimeoutException{
            long left=remaining();
            if(left<=0)throw new java.net.SocketTimeoutException("scan deadline");
            return Math.min(left,seconds*1000L);
        }
        void check()throws java.net.SocketTimeoutException{if(expired())throw new java.net.SocketTimeoutException("scan deadline");}
    }
}
