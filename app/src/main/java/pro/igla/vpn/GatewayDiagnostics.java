package pro.igla.vpn;
import java.util.ArrayDeque;
/** Bounded process-local diagnostics. Never log profile configurations or raw exception messages. */
final class GatewayDiagnostics {
 private static final ArrayDeque<String> lines=new ArrayDeque<>();
 static synchronized void reset(){lines.clear();}
 static synchronized void note(String value){
  String s=android.os.SystemClock.elapsedRealtime()+" "+value;
  if(s.length()>4096)s=s.substring(0,4096);
  if(lines.size()>=160)lines.removeFirst();lines.addLast(s);
  android.util.Log.i("IglaGatewayDiag",s);
 }
 static void failure(String stage,Throwable t){
  note(stage+" error="+GatewayExternalPolicy.safeFailure(t));
  for(int depth=0;t!=null&&depth<4;depth++,t=t.getCause()){
   StringBuilder b=new StringBuilder(t.getClass().getName());
   StackTraceElement[] stack=t.getStackTrace();
   for(int i=0;i<Math.min(stack.length,24);i++)b.append("\n at ").append(stack[i]);
   note(b.toString());
  }
 }
 static synchronized String snapshot(){return String.join("\n",lines);}
 private GatewayDiagnostics(){}
}
