package pro.igla.vpn;

import android.content.Context;
import android.util.Log;
import java.lang.reflect.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import org.json.*;


/** Dedicated local-only native parser/startup audit; no TUN, no HTTP probe,
 * no external VPN, no production credentials. Run in an isolated QA process. */
public class NativeCapabilityAudit {
    private static final ThreadLocal<StringBuilder> REPORT=new ThreadLocal<>();
    static String snapshot(){StringBuilder b=REPORT.get();return b==null?"":b.toString();}
    static void log(String line){Log.i(TAG,line);StringBuilder b=REPORT.get();if(b!=null)b.append(line).append('\n');}
    private static void assertTrue(String m,boolean v){if(!v)throw new AssertionError(m);}
    private static void assertFalse(String m,boolean v){assertTrue(m,!v);}
    private static void assertNotNull(String m,Object v){assertTrue(m,v!=null);}
    private static void assertEquals(String m,Object a,Object b){assertTrue(m,a.equals(b));}
    private static final AtomicBoolean RUNNING=new AtomicBoolean();
    public String run(Context context){return run(context,line->{});}
    public String run(Context context,Consumer<String> progress){
        if(!RUNNING.compareAndSet(false,true))return "Проверка ядер уже выполняется.";
        StringBuilder b=new StringBuilder();REPORT.set(b);
        try{
            log("igLA "+BuildConfig.VERSION_NAME+" · extended client/outbound matrix");
            log("Synthetic loopback fixtures only. No production profiles, TUN or traffic verification.");
            if(BuildConfig.DUAL_ENGINE)try{singBoxNativeParser(progress);}catch(Throwable e){log("sing-box AUDIT_ERROR "+detail(e));}
            else log("sing-box NOT_AVAILABLE_IN_BUILD");
            if(BuildConfig.SINGLE_APK_TUN)try{xrayNativeStartup(context,progress);}catch(Throwable e){log("Xray AUDIT_ERROR "+detail(e));}
            else log("Xray NOT_AVAILABLE_IN_BUILD");
            log("AUDIT_FINISHED · check individual status and counters; accepted does not prove traffic.");
            return b.toString();
        }finally{REPORT.remove();RUNNING.set(false);}
    }
    private static final String TAG="IglaCapabilityQA";
    private static final String BASE="vless://bf000d23-0752-40b4-affe-68f7707a9661@127.0.0.1:443?security=tls&sni=example.org&type=tcp";
    interface Validator { void check(String config) throws Exception; }
    static final class NativeCleanupException extends IllegalStateException {
        NativeCleanupException(Throwable cause){super("Native cleanup failed",cause);}
    }
    private static final class NativeStartFailed extends Exception {
        NativeStartFailed(){super("Native controller did not start");}
    }
    static final class NativeResult {
        final String status,reason;
        NativeResult(String status,String reason){this.status=status;this.reason=reason;}
        boolean accepted(){return "ACCEPTED".equals(status);}
        boolean error(){return "ERROR".equals(status);}
        @Override public String toString(){return status+(reason.isEmpty()?"":" ("+reason+")");}
    }
    static String detail(Throwable cause){
        if(cause==null)return "unknown";
        String message=cause.getMessage();
        if(message==null||message.isEmpty())return cause.getClass().getSimpleName();
        // Only synthetic fixture errors, not real subscription configurations.
        message=message.replaceAll("[\\r\\n\\t]+"," ");
        if(message.length()>220)message=message.substring(0,220)+"...";
        return cause.getClass().getSimpleName()+": "+message;
    }
    static NativeResult check(Validator v,JSONObject root) throws NativeCleanupException {
        try{v.check(root.toString());return new NativeResult("ACCEPTED","");}
        catch(NativeCleanupException fatal){throw fatal;}
        catch(InvocationTargetException rejected){
            Throwable cause=rejected.getCause();
            if(cause instanceof Error)throw (Error)cause;
            return new NativeResult("REJECTED",detail(cause));
        }catch(NativeStartFailed rejected){return new NativeResult("REJECTED",detail(rejected));}
        catch(Exception e){return new NativeResult("ERROR",detail(e));}
    }
    private static boolean report(String engine,String name,Validator v,JSONObject root) throws Exception {
        NativeResult result=check(v,root);
        log(engine+" "+name+" NATIVE_"+result+(result.accepted()?" (not traffic verified)":""));
        if(result.error())throw new IllegalStateException("Native probe infrastructure error: "+result);
        return result.accepted();
    }
    private static JSONObject outbound(JSONObject root) throws JSONException{return root.getJSONArray("outbounds").getJSONObject(0);}
    private static JSONObject copy(JSONObject root) throws JSONException{return new JSONObject(root.toString());}
    private static void auditGenerated(String engine,boolean xray,Validator validator) throws Exception {
        String key=java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[]{
            1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32});
        String head="vless://bf000d23-0752-40b4-affe-68f7707a9661@127.0.0.1:443?";
        String reality=head+"security=reality&sni=example.org&type=tcp&pbk="+key+"&sid=01&flow=xtls-rprx-vision";
        String[][] fixtures={
            {"reality",reality},
            {"reality.spx",reality+"&spx=%2F"},
            {"reality.alpn",reality+"&alpn=h2"},
            {"reality.fragment",reality+"&fragmentPackets=tlshello&fragmentLength=10-20&fragmentInterval=10-20"},
            {"tls.alpn",BASE+"&alpn=h2"},
            {"tls.fp",BASE+"&fp=firefox"},
            {"ws.ed.eh",head+"type=ws&security=tls&sni=example.org&path=%2Fws&ed=2048&eh=Sec-WebSocket-Protocol"},
            {"grpc.authority",head+"type=grpc&security=tls&sni=example.org&serviceName=qa&authority=example.org"},
            {"grpc.multi",head+"type=grpc&security=tls&sni=example.org&serviceName=qa&mode=multi"},
            {"xhttp",head+"type=xhttp&security=tls&sni=example.org&path=%2Fqa&mode=auto"},
            {"mkcp.seed",head+"type=kcp&security=none&seed=qa&mtu=1350"},
            {"hy2.salamander","hy2://fixture@127.0.0.1:443?sni=example.org&obfs=salamander&obfs-password=fixture"},
            {"hy2.hopping","hy2://fixture@127.0.0.1:443?sni=example.org&mport=443-444&hopInterval=10s"},
            {"hy2.bandwidth","hy2://fixture@127.0.0.1:443?sni=example.org&upmbps=10&downmbps=20"},
            {"tuic","tuic://bf000d23-0752-40b4-affe-68f7707a9661:fixture@127.0.0.1:443?sni=example.org&congestion_control=bbr&udp_relay_mode=native"}
        };
        for(String[] fixture:fixtures){
            Profile profile=Profile.parse(fixture[1]);
            CapabilityRegistry.Compiler compiler=xray?XrayConfig::createProbe:SingBoxConfig::create;
            CapabilityRegistry.Audit audit=CapabilityRegistry.inspect(profile,compiler);
            for(java.util.Map.Entry<String,CapabilityRegistry.Status> field:audit.fields.entrySet())
                log(engine+" "+fixture[0]+" "+field.getKey()+" "+field.getValue().name());
            String config;
            try{config=compiler.compile(profile);}
            catch(XrayConfig.InvalidProfile rejected){log(engine+" "+fixture[0]+" WRAPPER_REJECTED");continue;}
            try(XrayScanProxy inlet=new XrayScanProxy()){
                report(engine,fixture[0],validator,new JSONObject(inlet.configureStandalone(config,xray)));
            }
        }
    }
    public void singBoxNativeParser() throws Exception {singBoxNativeParser(line->{});}
    private void singBoxNativeParser(Consumer<String> progress) throws Exception {
        Class<?> api=Class.forName("io.nekohasekai.libbox.Libbox");
        log("sing-box binding="+api.getName());
        Method check=api.getMethod("checkConfig",String.class);
        Validator validator=config->check.invoke(null,config);
        try(XrayScanProxy proxy=new XrayScanProxy()){
            JSONObject base=new JSONObject(proxy.configureStandalone(SingBoxConfig.create(Profile.parse(BASE)),false));
            assertTrue("sing-box baseline must pass",report("sing-box","baseline",validator,base));
            JSONObject bad=copy(base);outbound(bad).put("type","igla_invalid_protocol_control");
            assertFalse("sing-box must reject invalid protocol",report("sing-box","invalid protocol",validator,bad));
            JSONObject unknown=copy(base);outbound(unknown).put("igla_unknown_control",true);
            report("sing-box","unknown field control",validator,unknown);
            JSONObject candidate=copy(base);outbound(candidate).getJSONObject("tls").put("record_fragment",true);
            report("sing-box","tls.record_fragment=true",validator,candidate);
            candidate=copy(base);outbound(candidate).getJSONObject("tls").put("record_fragment","invalid");
            report("sing-box","tls.record_fragment invalid type",validator,candidate);
        }
        try{auditGenerated("sing-box",false,validator);}catch(NativeCleanupException fatal){throw fatal;}catch(Exception e){log("sing-box legacy matrix error "+detail(e));}
        NativeOptionMatrix.uri("sing-box",false,validator,progress);
        NativeOptionMatrix.raw("sing-box",false,validator,progress);
    }
    public void xrayNativeStartup(Context context) throws Exception {xrayNativeStartup(context,line->{});}
    private void xrayNativeStartup(Context context,Consumer<String> progress) throws Exception {
        Context ctx=context.getApplicationContext();
        Class.forName("go.Seq").getMethod("setContext",Context.class).invoke(null,ctx);
        Class<?> lib=Class.forName("io.nekohasekai.libv2ray.Libv2ray");
        lib.getMethod("initCoreEnv",String.class,String.class).invoke(null,ctx.getFilesDir().getAbsolutePath(),"");
        log("Xray version="+lib.getMethod("checkVersionX").invoke(null));
        Class<?> callback=Class.forName("io.nekohasekai.libv2ray.CoreCallbackHandler");
        Method create=lib.getMethod("newCoreController",callback);
        Validator validator=config->{
            Object listener=Proxy.newProxyInstance(callback.getClassLoader(),new Class<?>[]{callback},
                (proxy,method,args)->{
                    if(method.getReturnType()==long.class)return 0L;
                    if(method.getReturnType()==int.class)return 0;
                    if(method.getReturnType()==boolean.class)return false;
                    return null;
                });
            Object controller=create.invoke(null,listener);
            Method start=null;
            for(Method m:controller.getClass().getMethods())if(m.getName().equals("startLoop")&&m.getParameterCount()==2)start=m;
            assertNotNull("Bundled Xray start API",start);
            Method stop=controller.getClass().getMethod("stopLoop");
            try{
                start.invoke(controller,config,-1);
                if(!Boolean.TRUE.equals(controller.getClass().getMethod("getIsRunning").invoke(controller)))throw new NativeStartFailed();
            }finally{
                try{stop.invoke(controller);}
                catch(Exception cleanup){throw new NativeCleanupException(cleanup);}
            }
        };
        try(XrayScanProxy proxy=new XrayScanProxy()){
            JSONObject base=new JSONObject(proxy.configureStandalone(XrayConfig.createProbe(Profile.parse(BASE)),true));
            assertTrue("Xray baseline must start",report("Xray","baseline",validator,base));
            JSONObject bad=copy(base);outbound(bad).put("protocol","igla_invalid_protocol_control");
            assertFalse("Xray must reject invalid protocol",report("Xray","invalid protocol",validator,bad));
            JSONObject unknown=copy(base);outbound(unknown).put("igla_unknown_control",true);
            report("Xray","unknown field control",validator,unknown);
            for(String field:new String[]{"delay","interval"}){
                JSONObject candidate=copy(base);
                JSONObject settings=new JSONObject().put("packets","tlshello").put("length","10-20").put(field,"10-20");
                JSONObject stream=outbound(candidate).getJSONObject("streamSettings");
                stream.put("finalmask",new JSONObject().put("tcp",new JSONArray().put(new JSONObject()
                    .put("type","fragment").put("settings",settings))));
                report("Xray","fragment."+field,validator,candidate);
                settings.put(field,new JSONObject().put("invalid",true));
                report("Xray","fragment."+field+" invalid type",validator,candidate);
            }
        }
        try{auditGenerated("Xray",true,validator);}catch(NativeCleanupException fatal){throw fatal;}catch(Exception e){log("Xray legacy matrix error "+detail(e));}
        NativeOptionMatrix.uri("Xray",true,validator,progress);
        NativeOptionMatrix.raw("Xray",true,validator,progress);
    }
}
