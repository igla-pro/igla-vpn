package pro.igla.vpn;
import android.net.Network;
import android.os.*;
import java.util.concurrent.Callable;
import java.util.function.BooleanSupplier;
final class GatewayPhoneCore {
 static void run(GatewayPhoneVpnService service,ParcelFileDescriptor fd,Profile p,boolean sing,Network uplink,BooleanSupplier stop,Runnable ready)throws Exception{
  GatewayOnlineCore.require(service,uplink);String config=GatewayOnlineConfig.createPhone(p,sing);
  Callable<String> exchange=()->{GatewayOnlineCore.require(service,uplink);if(!stop.getAsBoolean())ready.run();while(!stop.getAsBoolean()){GatewayOnlineCore.require(service,uplink);SystemClock.sleep(250);}return "PHONE_CORE_CLOSED";};
  if(sing)GatewayCoreFixture.singConfigured(service,fd,config,exchange,false,uplink);else GatewayCoreFixture.xrayConfigured(service,fd,config,exchange,false,uplink);
 }
 private GatewayPhoneCore(){}
}
