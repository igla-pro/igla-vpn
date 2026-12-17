package pro.igla.vpn;
import android.content.Context;
import android.net.*;
import android.os.*;
import android.system.*;
import java.util.concurrent.Callable;
import java.util.function.Consumer;
/** Serial core ownership of the master TUN. Best-effort protection, never a firewall. */
final class GatewaySharingCore {
 private static final class HealthFailure extends Exception {
  HealthFailure(String reason){super(reason);}
 }
 static String run(Context context,ParcelFileDescriptor master,GatewaySharingController controller,Callable<String> observe,Callable<String> proof,Callable<String> trip,Consumer<String> progress)throws Exception{
  if(!GatewayOfflinePolicy.enabled()||master==null||!master.getFileDescriptor().valid())throw new SecurityException("DEVICE_DIAGNOSTIC_REQUIRED");
  Network uplink=controller.attached!=null?controller.attached.physical:context.getSystemService(ConnectivityManager.class).getActiveNetwork();if(uplink==null)throw new SecurityException("NO_MOBILE_UPLINK");
  Callable<String> guard=()->{if(controller.attached!=null){if(!controller.attached.valid(context))throw new SecurityException("ACTIVE_VPN_CHANGED");}else GatewayOnlineCore.require(context,uplink);String r=observe.call();if(!r.startsWith("EXTERNAL_GUARD_OK | ")){GatewayDiagnostics.note("guard "+r);throw new SecurityException("MANUAL_UPSTREAM_LOST");}return r;};
  int mode=controller.protection;boolean protectedMode=GatewayProtectionPolicy.protectedMode(mode);
  String protection=" | protection="+GatewayProtectionPolicy.name(mode)+" | independentKillSwitch=false";
  GatewaySharingController.Choice choice=controller.first;int generation=0,retries=0;
  final long[] last={-1,-1,0};String lastProof="NOT_RUN";
  while(!controller.stopped()){
   guard.call();final GatewaySharingController.Choice c=choice;final int gen=++generation;controller.current=c;controller.generation=gen;
   final int attempt=retries;final boolean[] healthy={false};
   String config=controller.attached==null?GatewayOnlineConfig.createManual(c.profile,c.sing):null;
   progress.accept("SHARING_STARTING | generation="+gen+" | engine="+(c.sing?"sing-box":"Xray")+protection);
   Callable<String> exchange=()->{
    long nextProbe=0;int failures=0;String verdict="NOT_RUN",detail="";
    while(!controller.stopped()&&!controller.hasChange()){
     String stats=guard.call();long now=SystemClock.elapsedRealtime();
     if(nextProbe==0||protectedMode&&now>=nextProbe){
      boolean initial=nextProbe==0;String r;
      try{r=proof.call();}catch(Exception e){r="FAIL_EXTERNAL_CORE_PROBE | error="+GatewayExternalPolicy.safeFailure(e);}
      guard.call();verdict=GatewayExternalPolicy.manualProof(r);
      String direct=GatewayTunPolicy.field(r,"direct"),ip=GatewayTunPolicy.field(r,"ip");GatewayDiagnostics.note("probe verdict="+verdict+" error="+GatewayExternalPolicy.safeCode(GatewayTunPolicy.field(r,"error")));
      failures=GatewayProtectionPolicy.nextFailures(failures,verdict);
      if(GatewayProtectionPolicy.verified(verdict))healthy[0]=true;
      nextProbe=SystemClock.elapsedRealtime()+GatewayProtectionPolicy.PROBE_INTERVAL_MS;
      detail=" | generation="+gen+" | engine="+(c.sing?"sing-box":"Xray")+" | phoneProof="+verdict+" | phoneDirectIP="+(GatewayExternalPolicy.publicV4(direct)?direct:"unknown")+" | tunnelIP="+(GatewayExternalPolicy.publicV4(ip)?ip:"unknown")+" | probeError="+GatewayExternalPolicy.safeCode(GatewayTunPolicy.field(r,"error"))+" | healthFailures="+failures+" | retry="+attempt+protection;
      if(!controller.stopped()&&GatewayProtectionPolicy.failed(mode,failures,initial)){
       GatewayDiagnostics.note("SHARING_PROTECTION_FAILURE"+detail);progress.accept("SHARING_PROTECTION_FAILURE"+detail);
       // In stop mode shut down downstream while the native core is still alive.
       if(mode==GatewayProtectionPolicy.STOP){tripSafely(trip);throw new HealthFailure("PROTECTION_STOPPED");}
       throw new HealthFailure("PROTECTION_PROBE_FAILED");
      }
     }
     long sample=SystemClock.elapsedRealtime(),up=num(stats,"uploadBytes"),down=num(stats,"downloadBytes");
     long ur=GatewaySharingPolicy.rate(last[0],up,sample-last[2]),dr=GatewaySharingPolicy.rate(last[1],down,sample-last[2]);last[0]=up;last[1]=down;last[2]=sample;
     progress.accept((GatewayProtectionPolicy.verified(verdict)?"SHARING_READY":protectedMode?"SHARING_HEALTH_WARNING":"SHARING_UNVERIFIED")+detail+" | clients="+num(stats,"clients")+" | uploadBytes="+up+" | downloadBytes="+down+" | uploadBps="+ur+" | downloadBps="+dr);
     SystemClock.sleep(1000);
    }
    guard.call();return verdict;
   };
   try(ParcelFileDescriptor loan=ParcelFileDescriptor.dup(master.getFileDescriptor())){
    lastProof=controller.attached!=null?GatewayAttachedBridge.run(context,loan,controller.attached,exchange):c.sing?GatewayCoreFixture.singConfigured(context,loan,config,exchange,false,uplink):GatewayCoreFixture.xrayConfigured(context,loan,config,exchange,false,uplink);
   }catch(Exception failure){
    if(!protectedMode){if(controller.attached!=null)tripSafely(trip);throw failure;}
    if(controller.stopped()){tripSafely(trip);throw failure;}
    // The old core's finally block has returned. Never read the TUN alongside a native core.
    // A working generation earns a fresh retry budget, bounded consecutive recovery attempts.
    if(healthy[0])retries=0;
    if(GatewayProtectionPolicy.retry(mode,retries,controller.stopped())){
     try{guard.call();}catch(Exception lost){tripSafely(trip);throw lost;}
     retries++;progress.accept("SHARING_RECOVERING | attempt="+retries+" | discardedTUN=true"+protection);
     try{discardDuringGap(master,controller,guard);}catch(Exception lost){tripSafely(trip);throw lost;}
     if(controller.stopped())break;
     GatewaySharingController.Choice requested=controller.take();if(requested!=null){choice=requested;retries=0;}
     continue;
    }
    tripSafely(trip);throw failure;
   }
   if(controller.stopped())break;
   GatewaySharingController.Choice next=controller.take();if(next==null)throw new IllegalStateException("SWITCH_REQUEST_MISSING");choice=next;retries=0;
   progress.accept("SHARING_SWITCHING | generation="+generation+" | AP retained; existing connections may reset"+protection);
   if(protectedMode)try{discardDuringGap(master,controller,guard);}catch(Exception lost){tripSafely(trip);throw lost;}
  }
  return "SHARING_CORE_CLOSED | generations="+generation+" | lastPhoneProof="+lastProof+protection+" | externalClientDatapathVerified=false";
 }
 private static void tripSafely(Callable<String> trip){try{trip.call();}catch(Exception ignored){}}
 private static void discardDuringGap(ParcelFileDescriptor master,GatewaySharingController c,Callable<String> guard)throws Exception{
  long end=SystemClock.elapsedRealtime()+GatewayProtectionPolicy.RETRY_DELAY_MS;byte[] packet=new byte[65536];
  StructPollfd p=new StructPollfd();p.fd=master.getFileDescriptor();p.events=(short)OsConstants.POLLIN;
  while(!c.stopped()&&SystemClock.elapsedRealtime()<end){guard.call();if(Os.poll(new StructPollfd[]{p},150)>0&&(p.revents&OsConstants.POLLIN)!=0)Os.read(p.fd,packet,0,packet.length);}
 }
 private static long num(String r,String k){try{return Long.parseLong(GatewayTunPolicy.field(r,k));}catch(Exception e){return -1;}}
}
