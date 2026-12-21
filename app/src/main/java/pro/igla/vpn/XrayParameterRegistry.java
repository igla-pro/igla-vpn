package pro.igla.vpn;

import android.content.*;
import android.os.*;
import org.json.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/** Only the application process writes this persistent registry. No profile or raw value is stored. */
final class XrayParameterRegistry {
    static final String PREFS="xray_parameter_registry_v1";
    private static final Handler MAIN=new Handler(Looper.getMainLooper());
    private static final ArrayDeque<Job> QUEUE=new ArrayDeque<>();
    private static final Set<String> SCHEDULED=new HashSet<>();
    private static boolean restored;
    private static Job active;
    private static final class Job {
        Context ctx; String id, description, protocol, network, security, path, value;
        ServiceConnection connection;
        Runnable timeout;
        boolean bound;
    }
    static void observe(Context context,String config,String version){
        try{
            JSONObject root=new JSONObject(config);JSONArray out=root.optJSONArray("outbounds");
            if(out==null)return;
            for(int i=0;i<out.length();i++){
                JSONObject o=out.optJSONObject(i);if(o==null||!"proxy".equals(o.optString("tag")))continue;
                JSONObject stream=o.optJSONObject("streamSettings");if(stream==null)continue;
                for(String path:ParameterCompatibility.xrayPaths()){
                    Object value=ParameterCompatibility.get(o,path);
                    if(value==null||value==JSONObject.NULL||value instanceof JSONObject||value instanceof JSONArray)continue;
                    Job job=new Job();job.ctx=context.getApplicationContext();
                    job.protocol=o.optString("protocol");job.network=stream.optString("network","tcp");
                    job.security=stream.optString("security","none");job.path=path;
                    job.value=new JSONArray().put(value).toString();
                    if(job.value.length()>1024)continue;
                    String scope=version+" | "+job.protocol+" | "+job.network+" | "+job.security+" | "+path;
                    String signature=digest(job.value);
                    job.id=digest(scope+" | "+signature);
                    job.description=scope+" | value#"+signature.substring(0,12);
                    MAIN.post(()->enqueue(job));
                }
            }
        }catch(Exception ignored){/* never interrupt the actual connection */}
    }
    private static String digest(String s)throws Exception{
        byte[] bytes=MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        StringBuilder b=new StringBuilder();for(byte v:bytes)b.append(String.format(Locale.ROOT,"%02x",v&255));return b.toString();
    }
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences(PREFS,Context.MODE_PRIVATE);}
    private static void restore(Context c){
        if(restored)return;restored=true;
        SharedPreferences store=prefs(c);SharedPreferences.Editor edit=store.edit();
        for(Map.Entry<String,?> item:store.getAll().entrySet()){
            String line=String.valueOf(item.getValue());
            if(line.startsWith("PENDING\n"))edit.putString(item.getKey(),line.replaceFirst("PENDING","INTERRUPTED_NOT_VERIFIED"));
        }
        edit.commit();
    }
    private static void enqueue(Job job){
        restore(job.ctx);
        SharedPreferences store=prefs(job.ctx);
        if(store.contains(job.id)||SCHEDULED.contains(job.id)||QUEUE.size()>=64)return;
        SCHEDULED.add(job.id);QUEUE.add(job);pump();
    }
    private static void pump(){
        if(active!=null||QUEUE.isEmpty())return;
        Job job=QUEUE.remove();active=job;
        if(!prefs(job.ctx).edit().putString(job.id,"PENDING\n"+job.description).commit()){
            finish(job,"REGISTRY_WRITE_FAILED");return;
        }
        job.timeout=()->finish(job,"CRASH_OR_TIMEOUT");
        job.connection=new ServiceConnection(){
            public void onServiceConnected(ComponentName name,IBinder binder){
                if(active!=job)return;
                try{
                    Message m=Message.obtain(null,1);
                    Bundle b=new Bundle();b.putString("protocol",job.protocol);b.putString("network",job.network);
                    b.putString("security",job.security);b.putString("path",job.path);b.putString("value",job.value);
                    m.setData(b);m.replyTo=new Messenger(new Handler(Looper.getMainLooper(),reply->{
                        finish(job,reply.getData().getString("status","NOT_VERIFIED"));return true;
                    }));
                    new Messenger(binder).send(m);
                }catch(Exception e){finish(job,"WORKER_UNAVAILABLE");}
            }
            public void onServiceDisconnected(ComponentName name){finish(job,"CRASH_OR_TIMEOUT");}
            public void onBindingDied(ComponentName name){finish(job,"CRASH_OR_TIMEOUT");}
            public void onNullBinding(ComponentName name){finish(job,"WORKER_UNAVAILABLE");}
        };
        try{
            job.bound=job.ctx.bindService(new Intent(job.ctx,XrayParameterAuditService.class),job.connection,Context.BIND_AUTO_CREATE);
            if(!job.bound){finish(job,"WORKER_UNAVAILABLE");return;}
            MAIN.postDelayed(job.timeout,25000);
        }catch(Exception unavailable){finish(job,"WORKER_UNAVAILABLE");}
    }
    private static void finish(Job job,String status){
        if(active!=job)return;
        if(job.timeout!=null)MAIN.removeCallbacks(job.timeout);
        if(job.bound)try{job.ctx.unbindService(job.connection);}catch(Exception ignored){}
        prefs(job.ctx).edit().putString(job.id,status+"\n"+job.description).commit();
        if((status.contains("REJECTED")||status.contains("CRASH")||status.contains("FAILED"))&&job.ctx instanceof IglaApp)
            ((IglaApp)job.ctx).error("Xray · "+job.path+" · "+status+" · исходный параметр сохранён");
        SCHEDULED.remove(job.id);active=null;
        MAIN.postDelayed(XrayParameterRegistry::pump,1500);
    }
    static String report(Context ctx){
        restore(ctx);ArrayList<String> lines=new ArrayList<>();
        for(Object value:prefs(ctx).getAll().values())lines.add(String.valueOf(value));
        Collections.sort(lines);return lines.isEmpty()?"Пока нет результатов. Проверки запускаются после применения новых параметров Xray.":String.join("\n\n",lines);
    }
}
