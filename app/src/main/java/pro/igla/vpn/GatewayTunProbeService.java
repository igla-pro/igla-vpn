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

/** One fixed, addressless TUN probe. No shell command, registered network or upstream change. */
public final class GatewayTunProbeService extends Binder {
 static final String DESCRIPTOR="pro.igla.vpn.GatewayTunProbe";
 static final int PROBE=IBinderFirst(), DESTROY=16777115;
 private static int IBinderFirst(){return android.os.IBinder.FIRST_CALL_TRANSACTION;}
 private final Context context;
 private final int owner;
 public GatewayTunProbeService(Context context)throws android.content.pm.PackageManager.NameNotFoundException{
  this.context=context;
  owner=context.getPackageManager().getApplicationInfo("pro.igla.vpn",0).uid;
  attachInterface(null,DESCRIPTOR);
 }
 @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
  if(code==DESTROY){
   int caller=Binder.getCallingUid();
   if(caller!=2000&&caller!=0&&caller!=owner)throw new SecurityException("Unauthorized destroy");
   if(reply!=null)reply.writeNoException();
   System.exit(0);return true;
  }
  if(code!=PROBE)return super.onTransact(code,data,reply,flags);
  data.enforceInterface(DESCRIPTOR);
  if(Binder.getCallingUid()!=owner||android.os.Process.myUid()!=2000)throw new SecurityException("Shell probe denied");
  if(data.dataAvail()!=0)throw new SecurityException("Unexpected probe parameters");
  long token=Binder.clearCallingIdentity();
  String result;
  try{result=probe();}finally{Binder.restoreCallingIdentity(token);}
  reply.writeNoException();reply.writeString(result);return true;
 }
 private synchronized String probe(){
  ParcelFileDescriptor fd=null;String name=null,error="";
  boolean descriptor=false,present=false,closed=false,removed=false;
  try{
   if(context.checkSelfPermission("android.permission.MANAGE_TEST_NETWORKS")!=android.content.pm.PackageManager.PERMISSION_GRANTED)
    throw new SecurityException("MANAGE_TEST_NETWORKS");
   Object manager=context.getSystemService("test_network");
   if(manager==null)throw new IllegalStateException("TestNetworkManager absent");
   Object tun;
   try{tun=manager.getClass().getMethod("createTunInterface",LinkAddress[].class)
    .invoke(manager,(Object)new LinkAddress[0]);}
   catch(NoSuchMethodException old){
    tun=manager.getClass().getMethod("createTunInterface",java.util.Collection.class)
     .invoke(manager,java.util.Collections.emptyList());
   }
   fd=(ParcelFileDescriptor)tun.getClass().getMethod("getFileDescriptor").invoke(tun);
   name=(String)tun.getClass().getMethod("getInterfaceName").invoke(tun);
   descriptor=fd!=null&&fd.getFileDescriptor().valid();
   if(name!=null&&name.matches("[a-zA-Z0-9_-]{1,15}"))present=awaitInterface(name,true);
  }catch(Exception e){
   Throwable cause=e instanceof InvocationTargetException&&e.getCause()!=null?e.getCause():e;
   error=cause.getClass().getSimpleName();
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
