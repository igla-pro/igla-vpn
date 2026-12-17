package pro.igla.vpn;
import java.util.concurrent.atomic.*;
final class GatewaySharingController {
 static final class Choice {final Profile profile;final boolean sing;Choice(Profile p,boolean s){profile=java.util.Objects.requireNonNull(p);sing=s;}}
 final Choice first;final int type,protection;private final AtomicReference<Choice> pending=new AtomicReference<>();
 private final AtomicBoolean stopping=new AtomicBoolean();
 GatewaySharingController(Profile p,boolean sing,int t){this(p,sing,t,GatewayProtectionPolicy.OFF);}
 GatewaySharingController(Profile p,boolean sing,int t,int mode){if(!GatewaySharingPolicy.validType(t)||!GatewayProtectionPolicy.valid(mode))throw new IllegalArgumentException("type or mode");first=new Choice(p,sing);type=t;protection=mode;}
 boolean change(Profile p,boolean sing){if(stopping.get())return false;pending.set(new Choice(p,sing));return !stopping.get();}
 Choice take(){return stopping.get()?null:pending.getAndSet(null);}
 boolean hasChange(){return !stopping.get()&&pending.get()!=null;}
 void stop(){stopping.set(true);pending.set(null);}
 boolean stopped(){return stopping.get();}
}
