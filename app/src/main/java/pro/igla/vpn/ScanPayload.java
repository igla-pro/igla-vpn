package pro.igla.vpn;
import java.util.function.LongConsumer;

/** Bytes actually returned by the speed response InputStream, not requested
 * sample size or network-interface traffic. One meter spans every core/attempt
 * for a profile. Seal exactly once at commit or orderly interruption. */
final class ScanPayload implements LongConsumer {
 private long bytes;
 private boolean sealed;
 @Override public synchronized void accept(long n){
  if(n<0)throw new IllegalArgumentException("Negative payload");
  if(!sealed)bytes=Math.addExact(bytes,n);
 }
 synchronized long seal(){
  if(sealed)return 0;
  sealed=true;return bytes;
 }
}
