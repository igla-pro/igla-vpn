package pro.igla.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collection;
import java.util.TreeSet;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** Read-only snapshot. No preference writes, tethering changes, client identifiers or traffic. */
final class GatewayDeviceObservation {
 static String inspect(Context context,Object original){
  if(!GatewayCoreQaPolicy.deviceAllowed()||android.os.Process.myUid()!=2000)return "";
  Object tm=original,callback=null;Class<?> cb=null;Context observerContext=context;
  String attribution="original",value="unknown",getter="none",error="";boolean read=false,registered=false,closed=false;
  TreeSet<String> methods=new TreeSet<>();
  AtomicReference<String> upstream=new AtomicReference<>("unknown"),upstreamId=new AtomicReference<>("unknown"),upstreamIface=new AtomicReference<>("unknown"),activeId=new AtomicReference<>("unknown");
  AtomicInteger clients=new AtomicInteger(-1),events=new AtomicInteger();
  CountDownLatch initial=new CountDownLatch(2);
  try{
   try{Context shell=GatewayUpstreamExperiment.shellContext(context);Object manager=shell.getSystemService("tethering");if(manager!=null){tm=manager;observerContext=shell;attribution="shell";}}
   catch(Exception e){attribution="original:"+e.getClass().getSimpleName();}
   Class<?> type=tm.getClass();
   for(Method m:type.getMethods()){
    String name=m.getName(),lower=name.toLowerCase(Locale.ROOT);
    if(lower.contains("prefer")||lower.contains("upstream"))methods.add(name+"/"+m.getParameterCount());
   }
   for(String name:new String[]{"getPreferTestNetworks","isPreferTestNetworks","getPreferTestNetworksEnabled","isPreferTestNetworksEnabled"}){
    try{Method m=type.getMethod(name);if(m.getReturnType()!=boolean.class&&m.getReturnType()!=Boolean.class)continue;getter=name;Object result=m.invoke(tm);if(result instanceof Boolean){value=result.toString();read=true;break;}}
    catch(NoSuchMethodException ignored){}
    catch(Exception e){error+=";getter:"+GatewayNetworkProbe.describe(e);}
   }
   ConnectivityManager cm=observerContext.getSystemService(ConnectivityManager.class);
   cb=Class.forName("android.net.TetheringManager$TetheringEventCallback");
   callback=Proxy.newProxyInstance(cb.getClassLoader(),new Class<?>[]{cb},(p,m,a)->{
    switch(m.getName()){
     case "hashCode":return System.identityHashCode(p);
     case "equals":return p==a[0];
     case "toString":return "igla-device-observer";
     case "onUpstreamChanged":
      Network n=(Network)a[0];String state="none";
      upstreamId.set(n==null?"none":GatewaySystemSnapshot.safeNetId(n.toString()));
      upstreamIface.set(n==null?"none":"unknown");
      try{Network active=cm==null?null:cm.getActiveNetwork();activeId.set(active==null?"none":GatewaySystemSnapshot.safeNetId(active.toString()));if(n!=null&&cm!=null){android.net.LinkProperties lp=cm.getLinkProperties(n);if(lp!=null)upstreamIface.set(GatewaySystemSnapshot.safeIface(lp.getInterfaceName()));}}catch(RuntimeException ignored){}
      if(n!=null){state="unknown";try{NetworkCapabilities caps=cm==null?null:cm.getNetworkCapabilities(n);
       if(caps!=null)state=caps.hasTransport(7)?"TEST":caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)?"VPN":caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?"WIFI":caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)?"CELLULAR":caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)?"ETHERNET":"OTHER";
      }catch(RuntimeException ignored){}}
      upstream.set(state);if(events.incrementAndGet()==1)initial.countDown();return null;
     case "onClientsChanged":
      if(a!=null&&a.length==1&&a[0] instanceof Collection){int nClients=((Collection<?>)a[0]).size();if(clients.getAndSet(nClients)<0)initial.countDown();}return null;
     default:return null;
    }
   });
   type.getMethod("registerTetheringEventCallback",Executor.class,cb).invoke(tm,(Executor)Runnable::run,callback);registered=true;
   initial.await(2500,TimeUnit.MILLISECONDS);
  }catch(Exception e){error+=";snapshot:"+GatewayNetworkProbe.describe(e);}
  finally{if(registered)try{tm.getClass().getMethod("unregisterTetheringEventCallback",cb).invoke(tm,callback);closed=true;}catch(Exception e){error+=";unregister:"+GatewayNetworkProbe.describe(e);}}
  return " | preferenceRead="+read+" | preferenceValue="+value+" | preferenceMethod="+getter+" | preferenceCandidates="+String.join(",",methods)
   +" | attribution="+attribution+" | upstreamNetId="+upstreamId.get()+" | upstreamIface="+upstreamIface.get()+" | shellActiveNetId="+activeId.get()+" | upstreamType="+upstream.get()+" | upstreamEvents="+events.get()+" | clientCount="+(clients.get()<0?"unknown":Integer.toString(clients.get()))
   +" | externalClientObserved="+(clients.get()>0)+" | callbackClosed="+closed+" | upstreamMutation=false | clientDatapathVerified=false"+(error.isEmpty()?"":" | observationError="+error.replace('|','/'));
 }
 private GatewayDeviceObservation(){}
}
