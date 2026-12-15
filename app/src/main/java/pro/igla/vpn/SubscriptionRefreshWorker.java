package pro.igla.vpn;

import android.content.Context;
import android.net.*;
import androidx.annotation.NonNull;
import androidx.work.*;
import java.util.*;
import java.util.concurrent.*;

/** One OS-managed coordinator; each saved source keeps its own due time and backoff. */
public final class SubscriptionRefreshWorker extends Worker {
 static final String WORK="igla-subscription-refresh-v1";
 static final class Ticket {
  final Subscription.Cancellation cancellation=new Subscription.Cancellation();
  final CountDownLatch done=new CountDownLatch(1);
  void finish(){done.countDown();}
  void cancel(){cancellation.cancel();done.countDown();}
 }
 private volatile Ticket active;
 public SubscriptionRefreshWorker(@NonNull Context context,@NonNull WorkerParameters parameters){super(context,parameters);}
 static void reconcile(Context context,List<SubscriptionSources.Entry> entries){
  boolean enabled=false;for(SubscriptionSources.Entry e:entries)if(e.schedule.enabled()){enabled=true;break;}
  WorkManager wm=WorkManager.getInstance(context);
  if(!enabled){wm.cancelUniqueWork(WORK);return;}
  PeriodicWorkRequest request=new PeriodicWorkRequest.Builder(SubscriptionRefreshWorker.class,15,TimeUnit.MINUTES)
   .setInitialDelay(15,TimeUnit.MINUTES)
   .setConstraints(new Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build();
  wm.enqueueUniquePeriodicWork(WORK,ExistingPeriodicWorkPolicy.KEEP,request);
 }
 static Network eligibleNetwork(Context context,SubscriptionSchedule schedule){
  if(!schedule.enabled())return null;
  ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
  if(cm==null)return null;
  Network network=cm.getActiveNetwork();
  NetworkCapabilities caps=network==null?null:cm.getNetworkCapabilities(network);
  if(caps==null||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)||
     !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)||
     (schedule.wifiOnly&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)))return null;
  return network;
 }
 static List<SubscriptionSources.Entry> due(List<SubscriptionSources.Entry> entries,long now){
  List<SubscriptionSources.Entry> result=new ArrayList<>();
  for(SubscriptionSources.Entry e:entries)if(e.schedule.due(now))result.add(e);
  result.sort(Comparator.comparingLong(e->e.schedule.nextAttemptAt));
  return result;
 }
 @NonNull @Override public Result doWork(){
  IglaApp app=(IglaApp)getApplicationContext();
  try{
   int started=0;
   for(SubscriptionSources.Entry entry:due(app.subscriptionSources(),System.currentTimeMillis())){
    if(isStopped())break;
    if(eligibleNetwork(app,entry.schedule)==null)continue;
    Ticket ticket=new Ticket();active=ticket;
    app.main.post(()->app.autoRefresh(entry.id,ticket));
    if(!ticket.done.await(110,TimeUnit.SECONDS)){ticket.cancel();return Result.retry();}
    active=null;
    if(++started>=3)break;
   }
   return Result.success();
  }catch(InterruptedException stopped){Thread.currentThread().interrupt();return Result.retry();}
  catch(Exception unavailable){return Result.retry();}
  finally{Ticket ticket=active;if(ticket!=null)ticket.cancel();active=null;}
 }
 @Override public void onStopped(){Ticket ticket=active;if(ticket!=null)ticket.cancel();super.onStopped();}
}
