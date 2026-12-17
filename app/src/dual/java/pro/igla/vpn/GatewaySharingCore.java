package pro.igla.vpn;
import android.content.Context;
import android.net.*;
import android.os.*;
import java.util.concurrent.Callable;
import java.util.function.Consumer;
/** One master TUN/lease for the session, serial core replacements. Existing flows may disconnect. */
final class GatewaySharingCore {
 static String run(Context context,ParcelFileDescriptor master,GatewaySharingController controller,Callable<String> observe,Callable<String> proof,Consumer<String> progress)throws Exception{
  if(!GatewayOfflinePolicy.enabled()||master==null||!master.getFileDescriptor().valid())throw new SecurityException("DEVICE_DIAGNOSTIC_REQUIRED");
  Network uplink=context.getSystemService(ConnectivityManager.class).getActiveNetwork();if(uplink==null)throw new SecurityException("NO_MOBILE_UPLINK");
  Callable<String> guard=()->{GatewayOnlineCore.require(context,uplink);String r=observe.call();if(!r.startsWith("EXTERNAL_GUARD_OK | "))throw new SecurityException("MANUAL_UPSTREAM_LOST");return r;};
  GatewaySharingController.Choice choice=controller.first;int generation=0;
  final long[] last={-1,-1,0};String lastProof="NOT_RUN";
  while(!controller.stopped()){
   guard.call();final GatewaySharingController.Choice c=choice;final int gen=++generation;
   String config=GatewayOnlineConfig.createManual(c.profile,c.sing);
   progress.accept("SHARING_STARTING | generation="+gen+" | engine="+(c.sing?"sing-box":"Xray")+" | no Kill Switch");
   Callable<String> exchange=()->{
    guard.call();String r;
    try{r=proof.call();}catch(Exception e){r="FAIL_EXTERNAL_CORE_PROBE | error="+GatewayExternalPolicy.safeFailure(e);}
    guard.call();String verdict=GatewayExternalPolicy.manualProof(r),direct=GatewayTunPolicy.field(r,"direct"),ip=GatewayTunPolicy.field(r,"ip");
    String detail=" | generation="+gen+" | engine="+(c.sing?"sing-box":"Xray")+" | phoneProof="+verdict+" | phoneDirectIP="+(GatewayExternalPolicy.publicV4(direct)?direct:"unknown")+" | tunnelIP="+(GatewayExternalPolicy.publicV4(ip)?ip:"unknown")+" | probeError="+GatewayExternalPolicy.safeCode(GatewayTunPolicy.field(r,"error"));
    while(!controller.stopped()&&!controller.hasChange()){
     String stats=guard.call();long now=SystemClock.elapsedRealtime(),up=num(stats,"uploadBytes"),down=num(stats,"downloadBytes");
     long ur=GatewaySharingPolicy.rate(last[0],up,now-last[2]),dr=GatewaySharingPolicy.rate(last[1],down,now-last[2]);last[0]=up;last[1]=down;last[2]=now;
     progress.accept(("DISTINCT_VPN_IP".equals(verdict)?"SHARING_READY":"SHARING_UNVERIFIED")+detail+" | clients="+num(stats,"clients")+" | uploadBytes="+up+" | downloadBytes="+down+" | uploadBps="+ur+" | downloadBps="+dr+" | no Kill Switch");
     SystemClock.sleep(1000);
    }
    guard.call();return verdict;
   };
   try(ParcelFileDescriptor loan=ParcelFileDescriptor.dup(master.getFileDescriptor())){
    lastProof=c.sing?GatewayCoreFixture.singConfigured(context,loan,config,exchange,false,uplink):GatewayCoreFixture.xrayConfigured(context,loan,config,exchange,false,uplink);
   }
   if(controller.stopped())break;
   GatewaySharingController.Choice next=controller.take();if(next==null)throw new IllegalStateException("SWITCH_REQUEST_MISSING");choice=next;
   progress.accept("SHARING_SWITCHING | generation="+generation+" | AP retained; existing connections may reset");
  }
  return "SHARING_CORE_CLOSED | generations="+generation+" | lastPhoneProof="+lastProof+" | externalClientDatapathVerified=false";
 }
 private static long num(String r,String k){try{return Long.parseLong(GatewayTunPolicy.field(r,k));}catch(Exception e){return -1;}}
}
