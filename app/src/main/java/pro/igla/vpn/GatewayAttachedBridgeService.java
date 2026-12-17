package pro.igla.vpn;
import android.app.Service;
import android.content.Intent;
import android.os.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.Callable;
/** Bound in a dedicated process, never an Android VpnService. */
public final class GatewayAttachedBridgeService extends Service {
 private final AtomicBoolean running=new AtomicBoolean();
 @Override public IBinder onBind(Intent intent){return new Binder(){
  @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
   if(code!=GatewayAttachedBridge.RUN)return super.onTransact(code,data,reply,flags);
   data.enforceInterface(GatewayAttachedBridge.DESCRIPTOR);
   if(Binder.getCallingUid()!=android.os.Process.myUid()||!running.compareAndSet(false,true))throw new SecurityException("BRIDGE_CALLER_OR_BUSY");
   long identity=Binder.clearCallingIdentity();
   try(ParcelFileDescriptor fd=ParcelFileDescriptor.CREATOR.createFromParcel(data)){
    int port=data.readInt();String user=data.readString(),password=data.readString();int mtu=data.readInt();boolean udp=data.readInt()==1;IBinder cb=data.readStrongBinder();
    if(cb==null||data.dataAvail()!=0)throw new SecurityException("BRIDGE_PARAMETERS");
    String config=GatewayAttachedConfig.create(port,user,password,mtu,udp);
    Callable<String> exchange=()->{
     Parcel in=Parcel.obtain(),out=Parcel.obtain();
     try{in.writeInterfaceToken(GatewayAttachedBridge.CALLBACK);if(!cb.transact(GatewayAttachedBridge.RUN,in,out,0))throw new IllegalStateException("BRIDGE_PARENT_LOST");out.readException();return out.readString();}
     finally{in.recycle();out.recycle();}
    };
    java.lang.reflect.Method method=Class.forName("pro.igla.vpn.GatewayCoreFixture").getDeclaredMethod("xrayConfigured",android.content.Context.class,ParcelFileDescriptor.class,String.class,Callable.class,boolean.class);
    String result=(String)method.invoke(null,GatewayAttachedBridgeService.this,fd,config,exchange,false);
    reply.writeNoException();reply.writeString(result);
   }catch(Exception e){Throwable t=e instanceof java.lang.reflect.InvocationTargetException&&e.getCause()!=null?e.getCause():e;reply.writeException(new IllegalStateException(GatewayExternalPolicy.safeFailure(t)));}
   finally{running.set(false);Binder.restoreCallingIdentity(identity);}return true;
  }
 };}
}
