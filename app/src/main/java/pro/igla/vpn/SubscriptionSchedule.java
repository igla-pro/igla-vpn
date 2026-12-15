package pro.igla.vpn;
import org.json.*;

/** Persisted independent scheduling policy. No network or provider instruction can opt in. */
final class SubscriptionSchedule {
 static final int FOLLOW_PROVIDER=-1,MAX_HOURS=8760;
 static final long HOUR=3600000L;
 final int choiceHours,providerHours,failures;
 final boolean wifiOnly,directAllowed;
 final long nextAttemptAt;
 SubscriptionSchedule(int choice,int provider,boolean wifi,boolean direct,long next,int failures){
  if(choice<FOLLOW_PROVIDER||choice>MAX_HOURS||provider<0||provider>MAX_HOURS||next<0||failures<0||failures>20)
   throw new IllegalArgumentException("Invalid subscription schedule");
  if(choice!=0&&!direct)throw new IllegalArgumentException("Background access requires consent");
  choiceHours=choice;providerHours=provider;wifiOnly=wifi;directAllowed=direct;nextAttemptAt=next;this.failures=failures;
 }
 static SubscriptionSchedule defaults(){return new SubscriptionSchedule(0,0,true,false,0,0);}
 int hours(){return choiceHours==FOLLOW_PROVIDER?providerHours:choiceHours;}
 boolean enabled(){return directAllowed&&hours()>0;}
 boolean due(long now){return enabled()&&now>=nextAttemptAt;}
 SubscriptionSchedule configure(int choice,boolean wifi,boolean direct,long lastSuccess,long now){
  int hours=choice==FOLLOW_PROVIDER?providerHours:choice;
  long next=hours>0?Math.max(now,safeAdd(lastSuccess,hours*HOUR)):0;
  return new SubscriptionSchedule(choice,providerHours,wifi,choice!=0&&direct,next,0);
 }
 SubscriptionSchedule succeeded(int provider,long now){
  int h=choiceHours==FOLLOW_PROVIDER?provider:choiceHours;
  return new SubscriptionSchedule(choiceHours,provider,wifiOnly,directAllowed,h>0?safeAdd(now,h*HOUR):0,0);
 }
 SubscriptionSchedule failed(long now){
  int n=Math.min(20,failures+1);
  long delay=Math.min(6*HOUR,(HOUR/2)*(1L<<Math.min(4,n-1)));
  return new SubscriptionSchedule(choiceHours,providerHours,wifiOnly,directAllowed,safeAdd(now,delay),n);
 }
 private static long safeAdd(long a,long b){return a>Long.MAX_VALUE-b?Long.MAX_VALUE:a+b;}
 JSONObject serialize()throws JSONException{
  return new JSONObject().put("choiceHours",choiceHours).put("providerHours",providerHours).put("wifiOnly",wifiOnly)
   .put("directAllowed",directAllowed).put("nextAttemptAt",nextAttemptAt).put("failures",failures);
 }
 static SubscriptionSchedule parse(JSONObject j)throws JSONException{
  if(j==null)return defaults();
  return new SubscriptionSchedule(j.getInt("choiceHours"),j.getInt("providerHours"),j.getBoolean("wifiOnly"),
   j.getBoolean("directAllowed"),j.getLong("nextAttemptAt"),j.getInt("failures"));
 }
}
