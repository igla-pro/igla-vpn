package pro.igla.vpn;
import org.junit.Test;
import java.net.SocketTimeoutException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import static org.junit.Assert.*;
public class ProbeDeadlineTest {
    @Test public void outerTimeoutAbortsEvenNonInterruptibleCall()throws Exception{
        CountDownLatch release=new CountDownLatch(1);
        AtomicBoolean aborted=new AtomicBoolean();
        long start=System.nanoTime();
        try{
            ProbeDeadline.run(()->{while(true){try{release.await();return 1;}catch(InterruptedException ignored){}}},100,()->false,()->{aborted.set(true);release.countDown();});
            fail("expected timeout");
        }catch(SocketTimeoutException expected){assertTrue(aborted.get());assertTrue((System.nanoTime()-start)/1000000<1500);}
        finally{release.countDown();}
    }
    @Test public void successfulCallIsNotCancelled()throws Exception{
        assertEquals(Integer.valueOf(7),ProbeDeadline.run(()->7,1000,()->false,()->fail("unexpected abort")));
    }
    @Test public void cancellationDoesNotWaitForBlockedCall()throws Exception{
        AtomicBoolean cancel=new AtomicBoolean(true),aborted=new AtomicBoolean();
        try{ProbeDeadline.run(()->{fail("must not start");return 1;},5000,cancel::get,()->aborted.set(true));fail();}
        catch(java.io.IOException expected){assertTrue(aborted.get());}
    }
}
