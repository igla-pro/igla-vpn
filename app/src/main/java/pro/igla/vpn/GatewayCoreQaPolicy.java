package pro.igla.vpn;
import android.os.Build;
/** Fixed loopback-only fixture. Device diagnostics require a separate explicit build flag. */
final class GatewayCoreQaPolicy {
 static boolean deviceAllowed(){return permitsDevice(BuildConfig.QA_GATEWAY_DEVICE,BuildConfig.SINGLE_APK_TUN,BuildConfig.DUAL_ENGINE,BuildConfig.QA_GATEWAY_UPSTREAM,Build.VERSION.SDK_INT);}
 static boolean permitsDevice(boolean device,boolean single,boolean dual,boolean mutableUpstream,int sdk){return device&&single&&dual&&!mutableUpstream&&sdk==35;}
 static boolean allowed(){return deviceAllowed()||(BuildConfig.QA_GATEWAY_CORE&&BuildConfig.SINGLE_APK_TUN&&Build.VERSION.SDK_INT==35&&("ranchu".equals(Build.HARDWARE)||"goldfish".equals(Build.HARDWARE))&&("userdebug".equals(Build.TYPE)||"eng".equals(Build.TYPE)));}
 static GatewayTunProbeClient.CoreFixture fixture(String engine)throws Exception{
  if(!deviceAllowed()||!("Xray".equals(engine)||"sing-box".equals(engine)))throw new SecurityException("Device diagnostic only");
  return (GatewayTunProbeClient.CoreFixture)Class.forName("pro.igla.vpn.GatewayCoreFixture").getDeclaredMethod("create",String.class).invoke(null,engine);
 }
 static String offlineXray(android.content.Context context,android.os.ParcelFileDescriptor fd)throws Exception{
  if(!GatewayOfflinePolicy.enabled())throw new SecurityException("Offline Xray QA only");
  return (String)Class.forName("pro.igla.vpn.GatewayCoreFixture").getDeclaredMethod("offlineXray",android.content.Context.class,android.os.ParcelFileDescriptor.class).invoke(null,context,fd);
 }
 static String offlineComplex(android.content.Context context,android.os.ParcelFileDescriptor fd,java.util.function.BooleanSupplier active)throws Exception{
  if(!GatewayOfflinePolicy.enabled())throw new SecurityException("Offline QA only");
  return (String)Class.forName("pro.igla.vpn.GatewayComplexFixture").getDeclaredMethod("run",android.content.Context.class,android.os.ParcelFileDescriptor.class,java.util.function.BooleanSupplier.class).invoke(null,context,fd,active);
 }
 static byte[] response(byte[] input){byte[] b=input.clone();for(int i=0;i<b.length;i++)b[i]^=0x5a;return b;}
 private GatewayCoreQaPolicy(){}
}
