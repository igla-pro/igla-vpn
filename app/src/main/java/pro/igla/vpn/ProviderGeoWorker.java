package pro.igla.vpn;

import android.content.Context;
import android.net.*;
import androidx.annotation.NonNull;
import androidx.work.*;
import java.io.IOException;
import java.util.concurrent.*;

/** Subscription geo refresh is independent of the subscription's own schedule. */
public final class ProviderGeoWorker extends Worker {
 private static final String WORK="igla-provider-geo-v1";
 private final Subscription.Cancellation cancel=new Subscription.Cancellation();
 public ProviderGeoWorker(@NonNull Context c,@NonNull WorkerParameters p){super(c,p);}
 static void reconcile(Context c,boolean immediate){
  WorkManager wm=WorkManager.getInstance(c);
  if(new ProfileCatalog(c).providerGeoSources().isEmpty()){wm.cancelUniqueWork(WORK);wm.cancelUniqueWork(WORK+"-initial");return;}
  Constraints constraints=new Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build();
  wm.enqueueUniquePeriodicWork(WORK,ExistingPeriodicWorkPolicy.KEEP,new PeriodicWorkRequest.Builder(ProviderGeoWorker.class,15,TimeUnit.MINUTES).setConstraints(constraints).build());
  if(immediate)wm.enqueueUniqueWork(WORK+"-initial",ExistingWorkPolicy.KEEP,new OneTimeWorkRequest.Builder(ProviderGeoWorker.class).setConstraints(constraints).build());
 }
 private static Network network(Context c){
  ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);if(cm==null)return null;
  Network n=cm.getActiveNetwork();if(n==null)return null;
  NetworkCapabilities caps=cm.getNetworkCapabilities(n);
  return caps!=null&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)?n:null;
 }
 private void check(IglaApp app,Network n)throws IOException{
  if(isStopped()||cancel.cancelled()||!n.equals(network(app)))throw new IOException("Geo network changed");
  try{
   FutureTask<Boolean> idle=new FutureTask<>(()->app.state==IglaApp.State.IDLE&&!app.importing&&!app.checking&&!app.speedChecking);
   app.main.post(idle);if(!idle.get(5,TimeUnit.SECONDS))throw new IOException("VPN busy");
  }catch(Exception e){throw new IOException("Geo update deferred",e);}
 }
 @NonNull @Override public Result doWork(){
  IglaApp app=(IglaApp)getApplicationContext();Network n=network(app);if(n==null)return Result.success();
  try{
   check(app,n);
   for(ProviderGeoStore.Source source:new ProfileCatalog(app).providerGeoSources()){
    if(!ProviderGeoStore.due(app,source,System.currentTimeMillis()))continue;
    try{ProviderGeoStore.refresh(app,source,n,cancel,()->check(app,n));}
    catch(Exception failure){android.util.Log.w("IglaGeo","Provider geo update failed: "+failure.getClass().getSimpleName());}
   }
  }catch(Exception deferred){return Result.success();}
  return Result.success();
 }
 @Override public void onStopped(){cancel.cancel();super.onStopped();}
}
