package pro.igla.vpn;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.util.concurrent.*;
import java.util.function.BooleanSupplier;

/** Enforce an outer deadline even if a TLS provider or blocking I/O ignores
 * its own timeout. The caller owns disposal of the per-probe session. */
final class ProbeDeadline {
    private ProbeDeadline(){}
    static <T> T run(Callable<T> action,long limitMs,BooleanSupplier cancelled,Runnable abort)throws Exception{
        if(limitMs<=0)throw new SocketTimeoutException("probe timeout");
        long deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(limitMs);
        FutureTask<T> task=new FutureTask<>(action);
        boolean accepted=false;
        Thread worker=new Thread(task,"igla-bounded-probe");worker.setDaemon(true);
        try{
            if(cancelled.getAsBoolean())throw new IOException("cancelled");
            worker.start();
            while(!cancelled.getAsBoolean()){
                long left=deadline-System.nanoTime();
                if(left<=0)throw new SocketTimeoutException("probe timeout");
                try{
                    T value=task.get(Math.min(left,TimeUnit.MILLISECONDS.toNanos(50)),TimeUnit.NANOSECONDS);
                    if(cancelled.getAsBoolean())throw new IOException("cancelled");
                    if(System.nanoTime()>=deadline)throw new SocketTimeoutException("probe timeout");
                    accepted=true;return value;
                }catch(TimeoutException waiting){}
                catch(ExecutionException error){
                    Throwable cause=error.getCause();
                    if(cause instanceof Exception)throw (Exception)cause;
                    if(cause instanceof Error)throw (Error)cause;
                    throw new IOException("probe failed",cause);
                }
            }
            throw new IOException("cancelled");
        }finally{
            if(!accepted){task.cancel(true);abort.run();}
        }
    }
}
