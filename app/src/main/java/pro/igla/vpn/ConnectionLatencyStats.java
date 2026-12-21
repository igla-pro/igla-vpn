package pro.igla.vpn;

/** Successful socket handoffs only; monotonic durations, no endpoint data. */
final class ConnectionLatencyStats {
    private long count, protect, bind, ipc;
    synchronized void record(long protectNs,long bindNs,long ipcNs) {
        if(protectNs<0||bindNs<0||ipcNs<0)throw new IllegalArgumentException("negative timing");
        count++;protect+=protectNs;bind+=bindNs;ipc+=ipcNs;
    }
    synchronized Snapshot snapshot(){return new Snapshot(count,protect,bind,ipc);}
    static final class Snapshot {
        final long count,protect,bind,ipc;
        Snapshot(long count,long protect,long bind,long ipc){this.count=count;this.protect=protect;this.bind=bind;this.ipc=ipc;}
        String since(Snapshot before){
            long n=count-before.count;
            if(n<=0)return "IPC: нет новых подтверждённых сокетов";
            return "IPC: сокетов "+n+" · protect "+avg(protect-before.protect,n)
                +" · bind "+avg(bind-before.bind,n)+" · IPC до ACK "+avg(ipc-before.ipc,n)+" (среднее)";
        }
        private static String avg(long ns,long n){return String.format(java.util.Locale.ROOT,"%.2f мс",ns/1e6/n);}
    }
}
