package pro.igla.vpn;

import android.content.Context;
import android.net.*;
import android.provider.Settings;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/** Conservative per-boot identity of Android's ordinary default network.
 * Never store SSID, BSSID, subscriber ID, IP or raw network properties. */
final class ScanNetwork {
 private ScanNetwork(){}
 static String fingerprint(int boot,long handle,int transports){
  if(boot<0||handle==0||transports==0)return "";
  try{
   byte[] bytes=MessageDigest.getInstance("SHA-256").digest((boot+":"+handle+":"+transports).getBytes(StandardCharsets.UTF_8));
   StringBuilder s=new StringBuilder(64);for(byte b:bytes)s.append(String.format(Locale.ROOT,"%02x",b&255));return s.toString();
  }catch(Exception e){return "";}
 }
 static boolean matches(String expected,String actual){return expected!=null&&!expected.isEmpty()&&expected.equals(actual);}
 static String current(Context c){
  try{
   ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
   Network n=cm.getActiveNetwork();
   NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
   if(caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||
      !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)||
      !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))return "";
   int boot=Settings.Global.getInt(c.getContentResolver(),Settings.Global.BOOT_COUNT,-1);
   int transports=0;
   // Stable SDK 26 transports; other transports conservatively cannot resume.
   for(int i=0;i<=6;i++)if(caps.hasTransport(i))transports|=1<<i;
   return fingerprint(boot,n.getNetworkHandle(),transports);
  }catch(RuntimeException unavailable){return "";}
 }
}
