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
  guard.call();String config=GatewayOnlineConfig.createManual(profile,sing);
  Callable<String> exchange=()->{
   guard.call();String r=proof.call();guard.call();String direct=GatewayTunPolicy.field(r,"direct"),ip=GatewayTunPolicy.field(r,"ip");
   if(!r.startsWith("EXTERNAL_CORE_EGRESS | ")||!GatewayExternalPolicy.egress(direct,ip,ip))throw new SecurityException("VPN egress not distinct");
   progress.accept("MANUAL_READY | engine="+(sing?"sing-box":"Xray")+" | phoneDirectIP="+direct+" | tunnelIP="+ip+" | 180s | connect one client; no Kill Switch");
   long deadline=SystemClock.elapsedRealtime()+180000;
   while(!stop.getAsBoolean()&&SystemClock.elapsedRealtime()<deadline){guard.call();SystemClock.sleep(250);}
   guard.call();return "MANUAL_CORE_CLOSED | engine="+(sing?"sing-box":"Xray")+" | phoneDirectIP="+direct+" | tunnelIP="+ip+" | userStopped="+stop.getAsBoolean()+" | externalClientDatapathVerified=false";
  };
  return sing?GatewayCoreFixture.singConfigured(context,fd,config,exchange,false,uplink):GatewayCoreFixture.xrayConfigured(context,fd,config,exchange,false,uplink);
 }
 private GatewayManualFixture(){}
}
