package pro.igla.vpn;

import android.app.Service;
import android.content.*;
import android.os.*;
import java.lang.reflect.*;
import java.util.Arrays;
import java.util.concurrent.*;
import org.json.*;

/** Separate process. Synthetic loopback-only fixture, no TUN, no real profile, no remote requests. */
public final class XrayParameterAuditService extends Service {
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private volatile boolean running;
    private final Messenger messenger=new Messenger(new Handler(Looper.getMainLooper(),m->{
        if(m.what!=1||m.replyTo==null||running)return false;
        Bundle args=new Bundle(m.getData());Messenger reply=m.replyTo;running=true;
        worker.execute(()->{
            String status;
            try{status=test(args);}catch(Throwable e){status="WORKER_ERROR_NOT_VERIFIED";}
            running=false;
            try{Message answer=Message.obtain(null,2);Bundle result=new Bundle();result.putString("status",status);
                answer.setData(result);reply.send(answer);}catch(RemoteException ignored){}
        });return true;
    }));
    @Override public IBinder onBind(Intent intent){return messenger.getBinder();}
    @Override public void onDestroy(){
        worker.shutdownNow();super.onDestroy();
        if(running)android.os.Process.killProcess(android.os.Process.myPid());
    }
    private String test(Bundle b)throws Exception{
        String protocol=b.getString("protocol"),network=b.getString("network"),security=b.getString("security"),path=b.getString("path");
        if(!Arrays.asList(ParameterCompatibility.xrayPaths()).contains(path))return "NOT_RUN_UNCLASSIFIED";
        if(!Arrays.asList("vless","vmess","trojan","shadowsocks","socks").contains(protocol)
            ||!Arrays.asList("tcp","raw","ws","grpc","xhttp","httpupgrade","kcp","quic").contains(network)
            ||!Arrays.asList("none","tls","reality").contains(security))return "NOT_RUN_NO_MATCHING_FIXTURE";
        String uuid="bf000d23-0752-40b4-affe-68f7707a9661";
        JSONObject server=new JSONObject().put("address","127.0.0.1").put("port",443);
        JSONObject settings=new JSONObject();
        if("vless".equals(protocol)||"vmess".equals(protocol)){
            JSONObject user=new JSONObject().put("id",uuid);
            if("vless".equals(protocol))user.put("encryption","none");else user.put("alterId",0).put("security","auto");
            settings.put("vnext",new JSONArray().put(server.put("users",new JSONArray().put(user))));
        }else{
            if("trojan".equals(protocol))server.put("password","fixture");
            if("shadowsocks".equals(protocol))server.put("method","aes-128-gcm").put("password","fixture");
            settings.put("servers",new JSONArray().put(server));
        }
        JSONObject stream=new JSONObject().put("network",network).put("security",security);
        if("tls".equals(security))stream.put("tlsSettings",new JSONObject().put("serverName","localhost"));
        if("reality".equals(security))stream.put("realitySettings",new JSONObject().put("serverName","localhost")
            .put("fingerprint","chrome").put("password","AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA").put("shortId","01"));
        if("ws".equals(network))stream.put("wsSettings",new JSONObject().put("path","/qa"));
        if("grpc".equals(network))stream.put("grpcSettings",new JSONObject().put("serviceName","qa"));
        if("xhttp".equals(network))stream.put("xhttpSettings",new JSONObject().put("path","/qa").put("mode","auto"));
        if("kcp".equals(network))stream.put("kcpSettings",new JSONObject());
        JSONObject out=new JSONObject().put("protocol",protocol).put("tag","proxy").put("settings",settings).put("streamSettings",stream);
        if(path.startsWith("mux."))out.put("mux",new JSONObject().put("enabled",true));
        if(path.startsWith("streamSettings.sockopt."))stream.put("sockopt",new JSONObject());
        if(path.startsWith("streamSettings.")&&!path.startsWith("streamSettings.sockopt.")){
            String parent=path.split("\\.")[1];if(stream.optJSONObject(parent)==null)return "NOT_RUN_NO_MATCHING_FIXTURE";
        }
        JSONObject root=new JSONObject().put("inbounds",new JSONArray()).put("log",new JSONObject().put("loglevel","none")).put("outbounds",new JSONArray().put(out));
        Class.forName("go.Seq").getMethod("setContext",Context.class).invoke(null,getApplicationContext());
        Class<?> lib;
        try{lib=Class.forName("io.nekohasekai.libv2ray.Libv2ray");}catch(ClassNotFoundException e){lib=Class.forName("libv2ray.Libv2ray");}
        lib.getMethod("initCoreEnv",String.class,String.class).invoke(null,getFilesDir().getAbsolutePath(),"");
        try(XrayScanProxy inlet=new XrayScanProxy()){
            if(!accept(lib,inlet.configureStandalone(root.toString(),true)))return "BASELINE_REJECTED";
            Object value=new JSONArray(b.getString("value")).get(0);
            if(!ParameterCompatibility.set(out,path,value,true))return "NOT_RUN_NO_MATCHING_FIXTURE";
            if(!accept(lib,inlet.configureStandalone(root.toString(),true)))return "VALUE_REJECTED_EFFECT_UNKNOWN";
            ParameterCompatibility.set(out,path,new JSONObject().put("iglaInvalidType",true),true);
            if(!accept(lib,inlet.configureStandalone(root.toString(),true)))return "TYPE_VALIDATED_TRAFFIC_NOT_TESTED";
            ParameterCompatibility.set(out,path,new JSONArray().put(new JSONObject()),true);
            if(!accept(lib,inlet.configureStandalone(root.toString(),true)))return "TYPE_CONTROL_REJECTED_EFFECT_UNKNOWN";
            return "ACCEPTED_EFFECT_UNKNOWN";
        }
    }
    private boolean accept(Class<?> lib,String config)throws Exception {
        Class<?> cb=Class.forName(lib.getPackage().getName()+".CoreCallbackHandler");
        Object listener=Proxy.newProxyInstance(cb.getClassLoader(),new Class<?>[]{cb},(p,m,a)->{
            if(m.getReturnType()==long.class)return 0L;if(m.getReturnType()==int.class)return 0;
            if(m.getReturnType()==boolean.class)return false;return null;});
        Object ctrl=lib.getMethod("newCoreController",cb).invoke(null,listener);
        Method start=null;for(Method m:ctrl.getClass().getMethods())if(m.getName().equals("startLoop")&&m.getParameterCount()==2)start=m;
        if(start==null)throw new NoSuchMethodException("startLoop");
        try{
            try{start.invoke(ctrl,config,-1);}
            catch(InvocationTargetException rejected){return false;}
            return Boolean.TRUE.equals(ctrl.getClass().getMethod("getIsRunning").invoke(ctrl));
        }finally{ctrl.getClass().getMethod("stopLoop").invoke(ctrl);}
    }
}
