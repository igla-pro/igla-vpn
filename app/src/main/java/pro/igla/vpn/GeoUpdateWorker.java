package pro.igla.vpn;

import android.content.*;
import android.net.*;
import androidx.annotation.NonNull;
import androidx.work.*;
import java.io.IOException;
import java.util.concurrent.*;

/** Independent WorkManager schedule. No provider-controlled URL or automatic rule application. */
public final class GeoUpdateWorker extends Worker {
 static final String WORK="igla-geo-refresh-v1",KEY="geo_update_v1";
 private static final Object LOCK=new Object();
 private final Subscription.Cancellation cancel=new Subscription.Cancellation();
 public GeoUpdateWorker(@NonNull Context context,@NonNull WorkerParameters params){super(context,params);}
 private static SharedPreferences prefs(Context c){return c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE);}
 static GeoUpdatePolicy policy(Context c){
  try{return GeoUpdatePolicy.parse(prefs(c).getString(KEY,null));}
  catch(Exception invalid){return GeoUpdatePolicy.defaults();}
 }
 private static void save(Context c,GeoUpdatePolicy p)throws IOException{
  try{if(!prefs(c).edit().putString(KEY,p.serialize()).commit())throw new IOException("Geo policy save failed");}
  catch(org.json.JSONException e){throw new IOException(e);}
 }
 static boolean configure(Context c,int hours,boolean wifi,boolean consent){
  synchronized(LOCK){
   try{save(c,policy(c).configure(hours,wifi,consent,System.currentTimeMillis()));}
   catch(Exception invalid){return false;}
  }
  try{reconcile(c);return true;}catch(Exception unavailable){return false;}
 }
 static void reconcile(Context c){
  WorkManager wm=WorkManager.getInstance(c);
  if(!policy(c).schedule.enabled()){wm.cancelUniqueWork(WORK);return;}
  PeriodicWorkRequest request=new PeriodicWorkRequest.Builder(GeoUpdateWorker.class,15,TimeUnit.MINUTES)
   .setInitialDelay(15,TimeUnit.MINUTES)
   .setConstraints(new Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build();
  wm.enqueueUniquePeriodicWork(WORK,ExistingPeriodicWorkPolicy.KEEP,request);
 }
 static Network eligible(Context c,GeoUpdatePolicy p){
  Network n=SubscriptionRefreshWorker.eligibleNetwork(c,p.schedule);
  if(n==null)return null;
  ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
  NetworkCapabilities caps=cm.getNetworkCapabilities(n);
  return caps!=null&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)?n:null;
 }
 private static boolean idle(IglaApp app)throws Exception{
  FutureTask<Boolean> task=new FutureTask<>(()->app.state==IglaApp.State.IDLE&&!app.importing&&!app.checking&&!app.speedChecking);
  app.main.post(task);
  return task.get(5,TimeUnit.SECONDS);
 }
 private boolean stillAllowed(IglaApp app,GeoUpdatePolicy initial,Network network)throws Exception{
  if(isStopped()||cancel.cancelled()||!idle(app))return false;
  GeoUpdatePolicy now=policy(app);
  return now.schedule.enabled()&&now.revision.equals(initial.revision)&&network.equals(eligible(app,now));
 }
 @NonNull @Override public Result doWork(){
  IglaApp app=(IglaApp)getApplicationContext();
  GeoUpdatePolicy initial=policy(app);
  if(!initial.schedule.due(System.currentTimeMillis()))return Result.success();
  Network network=eligible(app,initial);
  if(network==null)return Result.success();
  try{
   if(!idle(app)||!stillAllowed(app,initial,network))return Result.success();
   try(GeoUpdateTransport transport=new GeoUpdateTransport(network,cancel)){
    GeoCatalog catalog=transport.catalog();
    boolean changed=GeoUpdateStore.refresh(app.getFilesDir(),catalog,transport::asset,action->{
     try{if(!stillAllowed(app,initial,network))throw new IOException("Geo update no longer eligible");}
     catch(Exception e){throw new IOException("Geo update cancelled",e);}
     synchronized(LOCK){
      cancel.check();
      GeoUpdatePolicy now=policy(app);
      if(isStopped()||!now.revision.equals(initial.revision)||!now.schedule.enabled()||!network.equals(eligible(app,now)))
       throw new IOException("Geo update cancelled");
      action.run();
     }
    });
    synchronized(LOCK){
     GeoUpdatePolicy now=policy(app);
     if(now.revision.equals(initial.revision)&&!isStopped()&&!cancel.cancelled())save(app,now.success(System.currentTimeMillis(),changed));
    }
   }
   return Result.success();
  }catch(Exception failure){
   android.util.Log.w("IglaGeo","Geo update failed: "+failure.getClass().getSimpleName());
   try{
    if(stillAllowed(app,initial,network)){
     synchronized(LOCK){
      GeoUpdatePolicy now=policy(app);
      if(now.revision.equals(initial.revision)&&!isStopped()&&!cancel.cancelled())save(app,now.failure(System.currentTimeMillis()));
     }
    }
   }catch(Exception ignored){return Result.retry();}
   return Result.success();
  }
 }
 @Override public void onStopped(){cancel.cancel();super.onStopped();}
}
