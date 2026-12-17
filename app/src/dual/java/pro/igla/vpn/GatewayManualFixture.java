package pro.igla.vpn;
import android.content.Context;
import android.net.*;
import android.os.*;
import java.util.concurrent.Callable;
import java.util.function.*;
/** Bounded, unprotected manual lab. No client-side attestation; no production claim. */
final class GatewayManualFixture {
 static String run(Context context,ParcelFileDescriptor fd,Profile profile,boolean sing,Callable<String> observe,Callable<String> proof,BooleanSupplier stop,Consumer<String> progress)throws Exception{
  if(!GatewayOfflinePolicy.enabled()||fd==null||!fd.getFileDescriptor().valid())throw new SecurityException("Device diagnostic only");
  ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);Network uplink=cm.getActiveNetwork();
  if(uplink==null)throw new SecurityException("No mobile uplink");
  Callable<String> guard=()->{GatewayOnlineCore.require(context,uplink);if(!"EXTERNAL_GUARD_OK".equals(observe.call()))throw new SecurityException("Manual upstream lost");return "";};
  progress.accept("MANUAL_PREPARING | engine="+(sing?"sing-box":"Xray"));guard.call();String config=GatewayOnlineConfig.createManual(profile,sing);
  Callable<String> exchange=()->{
   guard.call();progress.accept("MANUAL_CORE_STARTED | checking phone egress; do not connect client yet");
   String r;
   try{r=proof.call();}catch(Exception e){r="FAIL_EXTERNAL_CORE_PROBE | error="+GatewayExternalPolicy.safeFailure(e);}
   guard.call();
   String direct=GatewayTunPolicy.field(r,"direct"),ip=GatewayTunPolicy.field(r,"ip");
   String verdict=GatewayExternalPolicy.manualProof(r);
   boolean verified="DISTINCT_VPN_IP".equals(verdict);
   String evidence=" | engine="+(sing?"sing-box":"Xray")+" | phoneDirectIP="+(GatewayExternalPolicy.publicV4(direct)?direct:"unknown")+" | tunnelIP="+(GatewayExternalPolicy.publicV4(ip)?ip:"unknown")+" | phoneProof="+verdict+" | probeError="+GatewayExternalPolicy.safeCode(GatewayTunPolicy.field(r,"error"));
   progress.accept((verified?"MANUAL_READY":"MANUAL_CLIENT_TEST_UNVERIFIED")+evidence+" | 180s | connect one client; no Kill Switch");
   long deadline=SystemClock.elapsedRealtime()+180000;
   while(!stop.getAsBoolean()&&SystemClock.elapsedRealtime()<deadline){guard.call();SystemClock.sleep(250);}
   guard.call();return "MANUAL_CORE_CLOSED"+evidence+" | userStopped="+stop.getAsBoolean()+" | externalClientDatapathVerified=false";
  };
  return sing?GatewayCoreFixture.singConfigured(context,fd,config,exchange,false,uplink):GatewayCoreFixture.xrayConfigured(context,fd,config,exchange,false,uplink);
 }
 private GatewayManualFixture(){}
}
