package pro.igla.vpn;

import android.content.Context;
import android.net.LinkAddress;
import android.os.Binder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.os.SystemClock;
import java.net.NetworkInterface;
import java.lang.reflect.InvocationTargetException;

/** Fixed TUN and isolated network probes. No arbitrary commands or tethering upstream changes. */
public final class GatewayTunProbeService extends Binder {
 static final String DESCRIPTOR="pro.igla.vpn.GatewayTunProbe";
 static final int PROBE=IBinderFirst(), HANDSHAKE=IBinderFirst()+1, NETWORK=IBinderFirst()+2, NETWORK_CLOSE=IBinderFirst()+3, UPSTREAM_CAPS=IBinderFirst()+4, UPSTREAM_EXPERIMENT=IBinderFirst()+5, PACKET_PROBE=IBinderFirst()+6, PACKET_EXCHANGE=IBinderFirst()+7, PACKET_CLOSE=IBinderFirst()+8, CORE_FD=IBinderFirst()+9, CORE_EXCHANGE=IBinderFirst()+10, SYSTEM_DIAGNOSTICS=IBinderFirst()+11, OFFLINE_UPSTREAM=IBinderFirst()+12, OFFLINE_RESET=IBinderFirst()+13, OFFLINE_XRAY=IBinderFirst()+14, OFFLINE_XRAY_FD=IBinderFirst()+15, OFFLINE_XRAY_OK=IBinderFirst()+16, OFFLINE_XRAY_FAIL=IBinderFirst()+17, OFFLINE_COMPLEX=IBinderFirst()+18, LIVE_PREFLIGHT=IBinderFirst()+19, ONLINE_OPEN=IBinderFirst()+20, ONLINE_EXCHANGE=IBinderFirst()+21, ONLINE_STOP=IBinderFirst()+22, ONLINE_IPV4_EXCHANGE=IBinderFirst()+23, EXTERNAL_RUN=IBinderFirst()+24, EXTERNAL_FD=IBinderFirst()+25, EXTERNAL_OBSERVE=IBinderFirst()+26, EXTERNAL_CORE_PROBE=IBinderFirst()+27, EXTERNAL_OK=IBinderFirst()+28, EXTERNAL_FAIL=IBinderFirst()+29, EXTERNAL_CANCEL=IBinderFirst()+30, MANUAL_RUN=IBinderFirst()+31, SHARING_WIFI=IBinderFirst()+32, SHARING_USB=IBinderFirst()+33, RECOVER_WIFI=IBinderFirst()+34, RECOVER_USB=IBinderFirst()+35, SHARING_TRIP=IBinderFirst()+36, COMBINED_WIFI=IBinderFirst()+37, COMBINED_USB=IBinderFirst()+38, ATTACHED_WIFI=IBinderFirst()+39, ATTACHED_USB=IBinderFirst()+40, DESTROY=16777115;
 private static int IBinderFirst(){return android.os.IBinder.FIRST_CALL_TRANSACTION;}
 private final Context context;
 private final GatewayNetworkProbe networkProbe=new GatewayNetworkProbe();
 private final GatewayPacketProbe packetProbe=new GatewayPacketProbe();
 private final GatewayOfflineUpstream offline=new GatewayOfflineUpstream();
 private final GatewayExternalUpstream external=new GatewayExternalUpstream();
 // Shizuku may fall back to the no-argument constructor. Never access a system service
 // or resolve packages in either constructor; report context/identity failures after binding.
 public GatewayTunProbeService(){this(null);}
 public GatewayTunProbeService(Context context){
  this.context=context;
  attachInterface(null,DESCRIPTOR);
  android.util.Log.i("IglaGatewayProbe","UserService constructed; context="+(context!=null));
 }
 private boolean isOwner(int caller){
  if(context==null)return false;
  try{return "pro.igla.vpn".equals(context.getPackageName())&&context.getApplicationInfo().uid==caller;}
  catch(RuntimeException e){return false;}
 }
 @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
  if(code==DESTROY){
   int caller=Binder.getCallingUid();
   if(caller!=2000&&caller!=0&&!isOwner(caller))throw new SecurityException("Unauthorized destroy");
   if(reply!=null)reply.writeNoException();
   long token=Binder.clearCallingIdentity();try{external.cancelAndWait();offline.cancelAndWait();packetProbe.close();}finally{Binder.restoreCallingIdentity(token);}
   System.exit(0);return true;
  }
  if(code!=PROBE&&code!=HANDSHAKE&&code!=NETWORK&&code!=NETWORK_CLOSE&&code!=UPSTREAM_CAPS&&code!=UPSTREAM_EXPERIMENT&&code!=PACKET_PROBE&&code!=PACKET_EXCHANGE&&code!=PACKET_CLOSE&&code!=CORE_FD&&code!=CORE_EXCHANGE&&code!=SYSTEM_DIAGNOSTICS&&code!=OFFLINE_UPSTREAM&&code!=OFFLINE_RESET&&code!=OFFLINE_XRAY&&code!=OFFLINE_XRAY_FD&&code!=OFFLINE_XRAY_OK&&code!=OFFLINE_XRAY_FAIL&&code!=OFFLINE_COMPLEX&&code!=LIVE_PREFLIGHT&&code!=ONLINE_OPEN&&code!=ONLINE_EXCHANGE&&code!=ONLINE_STOP&&code!=ONLINE_IPV4_EXCHANGE&&code!=EXTERNAL_RUN&&code!=EXTERNAL_FD&&code!=EXTERNAL_OBSERVE&&code!=EXTERNAL_CORE_PROBE&&code!=EXTERNAL_OK&&code!=EXTERNAL_FAIL&&code!=EXTERNAL_CANCEL&&code!=MANUAL_RUN&&code!=SHARING_WIFI&&code!=SHARING_USB&&code!=RECOVER_WIFI&&code!=RECOVER_USB&&code!=SHARING_TRIP&&code!=COMBINED_WIFI&&code!=COMBINED_USB&&code!=ATTACHED_WIFI&&code!=ATTACHED_USB)return super.onTransact(code,data,reply,flags);
  data.enforceInterface(DESCRIPTOR);
  if(android.os.Process.myUid()!=2000)throw new SecurityException("Shell probe denied");
  // A context-less fallback exposes only a fixed failure string; never invokes privileged APIs.
  if(context==null&&code==HANDSHAKE){reply.writeNoException();reply.writeString("FAIL_CONTEXT");return true;}
  if(!isOwner(Binder.getCallingUid()))throw new SecurityException("Owner identity unavailable");
  boolean combinedCall=code==COMBINED_WIFI||code==COMBINED_USB;
  boolean attachedCall=code==ATTACHED_WIFI||code==ATTACHED_USB;
  android.os.IBinder check=combinedCall||attachedCall?data.readStrongBinder():null;
  android.net.Network existingVpn=attachedCall?android.net.Network.CREATOR.createFromParcel(data):null;
  android.net.Network existingPhysical=attachedCall?android.net.Network.CREATOR.createFromParcel(data):null;
  if(data.dataAvail()!=0||(combinedCall||attachedCall)&&check==null||attachedCall&&existingVpn.equals(existingPhysical))throw new SecurityException("Unexpected probe parameters");
  if(code==HANDSHAKE){
   reply.writeNoException();reply.writeString("HANDSHAKE_OK | UID=2000");return true;
  }
  long token=Binder.clearCallingIdentity();
  if(code==EXTERNAL_FD){
   try(ParcelFileDescriptor loan=external.awaitLoan()){reply.writeNoException();loan.writeToParcel(reply,0);return true;}
   catch(Exception e){throw new IllegalStateException("EXTERNAL_TUN_LOAN_"+GatewayExternalPolicy.safeFailure(e));}
   finally{Binder.restoreCallingIdentity(token);}
  }
  if(code==SHARING_TRIP){try{reply.writeNoException();reply.writeString(external.trip());return true;}finally{Binder.restoreCallingIdentity(token);}}
  if(code==EXTERNAL_CANCEL){try{external.requestCancel();reply.writeNoException();reply.writeString("EXTERNAL_CANCEL_ACK");return true;}finally{Binder.restoreCallingIdentity(token);}}
  if(code==EXTERNAL_OK||code==EXTERNAL_FAIL){
   try{external.complete(code==EXTERNAL_OK);reply.writeNoException();reply.writeString("EXTERNAL_ACK");return true;}
   finally{Binder.restoreCallingIdentity(token);}
  }
  if(code==EXTERNAL_CORE_PROBE){
   try{String report=external.coreProbe();reply.writeNoException();reply.writeString(report);return true;}
   catch(Exception e){reply.writeNoException();reply.writeString("FAIL_EXTERNAL_CORE_PROBE | error="+GatewayExternalPolicy.safeFailure(e));return true;}
   finally{Binder.restoreCallingIdentity(token);}
  }
  if(code==OFFLINE_XRAY_FD){
   try(ParcelFileDescriptor loan=offline.awaitCore()){reply.writeNoException();loan.writeToParcel(reply,0);return true;}
   catch(Exception e){throw new IllegalStateException("Offline Xray loan: "+GatewayNetworkProbe.describe(e));}
   finally{Binder.restoreCallingIdentity(token);}
  }
  if(code==OFFLINE_XRAY_OK||code==OFFLINE_XRAY_FAIL){
   try{offline.completeCore(code==OFFLINE_XRAY_OK);reply.writeNoException();reply.writeString("CORE_RESULT_ACK");return true;}
   finally{Binder.restoreCallingIdentity(token);}
  }
  if(code==CORE_FD){
   try(ParcelFileDescriptor loan=packetProbe.loanCoreFd()){reply.writeNoException();loan.writeToParcel(reply,0);return true;}
   catch(Exception e){throw new IllegalStateException("Core TUN loan: "+GatewayNetworkProbe.describe(e));}
   finally{Binder.restoreCallingIdentity(token);}
  }
  String result;
  try{result=attachedCall?external.run(context,true,code==ATTACHED_WIFI?0:1,false,check,existingVpn,existingPhysical):code==COMBINED_WIFI||code==COMBINED_USB?external.run(context,true,code==COMBINED_WIFI?0:1,true,check):code==RECOVER_WIFI||code==RECOVER_USB?GatewayExternalUpstream.recover(context,code==RECOVER_WIFI?0:1):code==SHARING_WIFI||code==SHARING_USB?external.run(context,true,code==SHARING_WIFI?0:1):code==MANUAL_RUN?external.run(context,true):code==EXTERNAL_RUN?external.run(context):code==EXTERNAL_OBSERVE?external.observe():code==NETWORK?networkProbe.open(context):code==NETWORK_CLOSE?networkProbe.close():code==ONLINE_OPEN?packetProbe.openOnline(context):code==ONLINE_EXCHANGE||code==ONLINE_STOP||code==ONLINE_IPV4_EXCHANGE?packetProbe.onlineExchange(code==ONLINE_STOP,code==ONLINE_IPV4_EXCHANGE):code==LIVE_PREFLIGHT?GatewaySystemDiagnostics.livePreflight(context):code==OFFLINE_COMPLEX?offline.runComplex(context):code==OFFLINE_XRAY?offline.runXray(context):code==OFFLINE_UPSTREAM||code==OFFLINE_RESET?offline.run(context,code==OFFLINE_RESET):code==SYSTEM_DIAGNOSTICS?GatewaySystemDiagnostics.inspect(context):code==UPSTREAM_CAPS?GatewayUpstreamProbe.inspect(context):code==UPSTREAM_EXPERIMENT?GatewayUpstreamExperiment.run(context):code==PACKET_PROBE?packetProbe.open(context):code==PACKET_EXCHANGE?packetProbe.exchange():code==PACKET_CLOSE?packetProbe.close():code==CORE_EXCHANGE?packetProbe.coreExchange():probe();}finally{Binder.restoreCallingIdentity(token);}
  reply.writeNoException();reply.writeString(result);return true;
 }
 private synchronized String probe(){
  ParcelFileDescriptor fd=null;String name=null,error="",stage="permission";
  boolean descriptor=false,present=false,closed=false,removed=false;
  try{
   if(context.checkSelfPermission("android.permission.MANAGE_TEST_NETWORKS")!=android.content.pm.PackageManager.PERMISSION_GRANTED)
    throw new SecurityException("MANAGE_TEST_NETWORKS");
   stage="get_system_service";Object manager=context.getSystemService("test_network");
   if(manager==null)throw new IllegalStateException("TestNetworkManager absent");
   stage="create_tun";Object tun;
   try{tun=manager.getClass().getMethod("createTunInterface",LinkAddress[].class)
    .invoke(manager,(Object)new LinkAddress[0]);}
   catch(NoSuchMethodException old){
    tun=manager.getClass().getMethod("createTunInterface",java.util.Collection.class)
     .invoke(manager,java.util.Collections.emptyList());
   }
   stage="get_fd";fd=(ParcelFileDescriptor)tun.getClass().getMethod("getFileDescriptor").invoke(tun);
   name=(String)tun.getClass().getMethod("getInterfaceName").invoke(tun);
   descriptor=fd!=null&&fd.getFileDescriptor().valid();
   stage="observe_interface";if(name!=null&&name.matches("[a-zA-Z0-9_-]{1,15}"))present=awaitInterface(name,true);
  }catch(Exception e){
   Throwable cause=e instanceof InvocationTargetException&&e.getCause()!=null?e.getCause():e;
   error=stage+":"+cause.getClass().getSimpleName();
  }finally{
   if(fd!=null)try{fd.close();closed=true;}catch(java.io.IOException e){error="CloseIOException";}
   if(present&&closed)try{removed=awaitInterface(name,false);}catch(Exception e){error="CleanupVerificationFailed";}
  }
  return GatewayTunPolicy.verdict(descriptor,present,closed,removed)+" | UID="+android.os.Process.myUid()
   +" | interface="+(name==null?"—":name)+" | fd="+descriptor+" | present="+present
   +" | closed="+closed+" | removed="+removed+(error.isEmpty()?"":" | error="+error);
 }
 private static boolean awaitInterface(String name,boolean exists)throws java.net.SocketException{
  long end=SystemClock.elapsedRealtime()+1500;
  do{
   if((NetworkInterface.getByName(name)!=null)==exists)return true;
   SystemClock.sleep(50);
  }while(SystemClock.elapsedRealtime()<end);
  return false;
 }
}
