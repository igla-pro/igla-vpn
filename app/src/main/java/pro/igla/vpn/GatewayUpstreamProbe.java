package pro.igla.vpn;

import android.content.Context;
import android.content.pm.PackageManager;
import android.net.Network;
import java.lang.reflect.Method;
import java.util.concurrent.Executor;

/** Read-only capability inventory. Never changes a global tethering preference. */
final class GatewayUpstreamProbe {
 private static boolean has(Class<?> type,String name,Class<?>... parameters){
  try{type.getMethod(name,parameters);return true;}catch(NoSuchMethodException e){return false;}
 }
 static String inspect(Context context){
  if(android.os.Process.myUid()!=2000||context==null||
    context.checkSelfPermission("android.permission.TETHER_PRIVILEGED")!=PackageManager.PERMISSION_GRANTED||
    context.checkSelfPermission("android.permission.NETWORK_SETTINGS")!=PackageManager.PERMISSION_GRANTED)
   return "FAIL_CAPABILITIES | error=permission";
  try{
   Object tm=context.getSystemService("tethering");
   if(tm==null)return "FAIL_CAPABILITIES | error=manager_unavailable";
   Object em=context.getSystemService("ethernet");
   boolean ethernetFeature=context.getPackageManager().hasSystemFeature("android.hardware.ethernet");
   boolean usbHostFeature=context.getPackageManager().hasSystemFeature("android.hardware.usb.host");
   boolean ethernetTestApi=em!=null&&has(em.getClass(),"setIncludeTestInterfaces",boolean.class);
   boolean ethernetRequest=false;
   if(em!=null)try{
    Class<?> cb=Class.forName("android.net.EthernetManager$TetheredInterfaceCallback");
    ethernetRequest=has(em.getClass(),"requestTetheredInterface",Executor.class,cb);
   }catch(ClassNotFoundException ignored){}
   Class<?> type=tm.getClass();
   boolean setter=has(type,"setPreferTestNetworks",boolean.class);
   boolean getter=has(type,"getPreferTestNetworks")||has(type,"isPreferTestNetworks");
   String deviceReport=GatewayCoreQaPolicy.deviceAllowed()?GatewayDeviceObservation.inspect(context,tm):"";
   // Method presence alone is not a verified restore mechanism on a real device.
   if(GatewayCoreQaPolicy.deviceAllowed())getter=GatewayTunPolicy.fieldTrue(deviceReport,"preferenceRead");
   boolean stop=has(type,"stopAllTethering");
   boolean callback=false;
   try{
    Class<?> cb=Class.forName("android.net.TetheringManager$TetheringEventCallback");
    callback=has(type,"registerTetheringEventCallback",Executor.class,cb)&&
      has(type,"unregisterTetheringEventCallback",cb)&&has(cb,"onUpstreamChanged",Network.class);
   }catch(ClassNotFoundException ignored){}
   String active="unknown",error="";
   try{
    Method get=type.getMethod("getTetheredIfaces");
    Object value=get.invoke(tm);
    if(value instanceof String[])active=Integer.toString(((String[])value).length);
   }catch(Exception e){error=" | inspectError="+GatewayNetworkProbe.describe(e);}
   // Method presence is not permission or operational proof. In particular no
   // claim that stopping tethering is atomic with upstream failure.
   return "CAPABILITIES | readOnly=true | setter="+setter+" | preferenceGetter="+getter
    +" | upstreamCallback="+callback+" | stopAll="+stop+" | activeIfaces="+active
    +" | ethernetManager="+(em!=null)+" | ethernetFeature="+ethernetFeature+" | usbHostFeature="+usbHostFeature+" | ethernetTestApi="+ethernetTestApi+" | ethernetRequest="+ethernetRequest
    +" | gatewayEnabled=false | release="+GatewayReleasePolicy.blocker(setter,getter,callback,stop,false,false,false,false)+error+deviceReport;
  }catch(Exception e){return "FAIL_CAPABILITIES | error="+GatewayNetworkProbe.describe(e);}
 }
 private GatewayUpstreamProbe(){}
}
