package pro.igla.vpn;
import android.content.*;
import android.os.*;
import java.util.concurrent.*;
/** Bridge process owns only the second TUN adapter; the already-connected phone core is untouched. */
final class GatewayAttachedBridge {
 static final String DESCRIPTOR="pro.igla.vpn.GatewayAttachedBridge",CALLBACK="pro.igla.vpn.GatewayAttachedBridgeCallback";
 static final int RUN=IBinder.FIRST_CALL_TRANSACTION;
 static String run(Context context,ParcelFileDescriptor fd,GatewayAttachedSession session,Callable<String> exchange)throws Exception{
  CountDownLatch ready=new CountDownLatch(1);java.util.concurrent.atomic.AtomicReference<IBinder> remote=new java.util.concurrent.atomic.AtomicReference<>();
  ServiceConnection sc=new ServiceConnection(){
   public void onServiceConnected(ComponentName n,IBinder b){remote.set(b);ready.countDown();}
   public void onServiceDisconnected(ComponentName n){remote.set(null);ready.countDown();}
   public void onBindingDied(ComponentName n){onServiceDisconnected(n);}
   public void onNullBinding(ComponentName n){onServiceDisconnected(n);}
  };
  if(!context.bindService(new Intent(context,GatewayAttachedBridgeService.class),sc,Context.BIND_AUTO_CREATE))throw new IllegalStateException("BRIDGE_BIND_FAILED");
  try{
   if(!ready.await(10,TimeUnit.SECONDS)||remote.get()==null)throw new IllegalStateException("BRIDGE_BIND_TIMEOUT");
   IBinder cb=new Binder(){
    @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
     if(code!=RUN)return super.onTransact(code,data,reply,flags);
     data.enforceInterface(CALLBACK);
     if(Binder.getCallingUid()!=android.os.Process.myUid()||data.dataAvail()!=0)throw new SecurityException("BRIDGE_CALLER");
     long token=Binder.clearCallingIdentity();
     try{String r=exchange.call();reply.writeNoException();reply.writeString(r);}
     catch(Exception e){GatewayDiagnostics.failure("attached exchange",e);reply.writeException(new IllegalStateException(GatewayExternalPolicy.safeFailure(e)));}
     finally{Binder.restoreCallingIdentity(token);}return true;
    }
   };
   Parcel in=Parcel.obtain(),out=Parcel.obtain();
   try{
    in.writeInterfaceToken(DESCRIPTOR);fd.writeToParcel(in,0);in.writeInt(session.inlet.gatewayPort);
    in.writeString(session.inlet.user);in.writeString(session.inlet.password);in.writeInt(session.connection.mtu);in.writeInt(session.connection.allowUdp?1:0);in.writeStrongBinder(cb);
    if(!remote.get().transact(RUN,in,out,0))throw new IllegalStateException("BRIDGE_TRANSACTION");out.readException();return out.readString();
   }finally{in.recycle();out.recycle();}
  }finally{context.unbindService(sc);}
 }
 private GatewayAttachedBridge(){}
}
