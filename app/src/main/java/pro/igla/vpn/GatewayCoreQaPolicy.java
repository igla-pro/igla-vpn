package pro.igla.vpn;
import android.os.Build;
/** This fixture is never enabled in a distributed APK. */
final class GatewayCoreQaPolicy {
 static boolean allowed(){return BuildConfig.QA_GATEWAY_CORE&&BuildConfig.SINGLE_APK_TUN&&Build.VERSION.SDK_INT==35&&("ranchu".equals(Build.HARDWARE)||"goldfish".equals(Build.HARDWARE))&&("userdebug".equals(Build.TYPE)||"eng".equals(Build.TYPE));}
 static byte[] response(byte[] input){byte[] b=input.clone();for(int i=0;i<b.length;i++)b[i]^=0x5a;return b;}
 private GatewayCoreQaPolicy(){}
}
