package pro.igla.vpn;

import android.content.Context;
import android.util.Log;
import java.lang.reflect.*;
import org.json.*;


/** Dedicated local-only native parser/startup audit; no TUN, no HTTP probe,
 * no external VPN, no production credentials. Run in an isolated QA process. */
public class NativeCapabilityAudit {
    private static final ThreadLocal<StringBuilder> REPORT=new ThreadLocal<>();
    private static final ThreadLocal<java.util.function.Consumer<String>> SINK=new ThreadLocal<>();
    private static final ThreadLocal<java.util.function.BooleanSupplier> STOP=new ThreadLocal<>();
    static void checkpoint(){java.util.function.BooleanSupplier s=STOP.get();if(s!=null&&s.getAsBoolean())throw new java.util.concurrent.CancellationException();}
    static void log(String line){Log.i(TAG,line);StringBuilder b=REPORT.get();if(b!=null)b.append(line).append('\n');java.util.function.Consumer<String> s=SINK.get();if(s!=null)s.accept(line);}
    private static void assertTrue(String m,boolean v){if(!v)throw new AssertionError(m);}
    private static void assertFalse(String m,boolean v){assertTrue(m,!v);}
    private static void assertNotNull(String m,Object v){assertTrue(m,v!=null);}
    private static void assertEquals(String m,Object a,Object b){assertTrue(m,a.equals(b));}
    public String run(Context context){
        return run(context,line->{},()->false); 
    }
    public String run(Context context,java.util.function.Consumer<String> sink,java.util.function.BooleanSupplier cancel){
        StringBuilder b=new StringBuilder();REPORT.set(b);SINK.set(sink);STOP.set(cancel);
        try{
            log("igLA "+BuildConfig.VERSION_NAME+" Android API "+android.os.Build.VERSION.SDK_INT+" "+java.util.Arrays.toString(android.os.Build.SUPPORTED_ABIS));
            log("LOCAL_ONLY · per-case CONFIG/TRAFFIC status · no user profiles");
            log("BUILD_FLAGS DUAL_ENGINE="+BuildConfig.DUAL_ENGINE+" SINGLE_APK_TUN="+BuildConfig.SINGLE_APK_TUN);
            boolean singOk=false,xrayOk=false;
            if(binding("sing-box","io.nekohasekai.libbox.Libbox")){
                try{singBoxNativeParser();singOk=true;log("sing-box MATRIX_FINISHED");log("sing-box LOCAL_TRAFFIC NOT_RUN (separate device validation)");}
                catch(java.util.concurrent.CancellationException e){throw e;}
                catch(Throwable e){log("sing-box AUDIT_ERROR "+describe(e));}
            }
            checkpoint();
            if(binding("Xray","io.nekohasekai.libv2ray.Libv2ray")){
                try{xrayNativeStartup(context);xrayOk=true;log("Xray MATRIX_FINISHED");LocalNativeTrafficAudit.run(context,true);}
                catch(java.util.concurrent.CancellationException e){throw e;}
                catch(Throwable e){log("Xray AUDIT_ERROR "+describe(e));}
            }
            log(singOk&&xrayOk?"AUDIT_FINISHED (configuration and local payload cases; remote traffic NOT_RUN; see individual statuses)":
                "AUDIT_INCOMPLETE sing-box="+(singOk?"FINISHED":"NOT_COMPLETED")+" Xray="+(xrayOk?"FINISHED":"NOT_COMPLETED")+" (remaining cases NOT_RUN)");
            return b.toString();
        }catch(java.util.concurrent.CancellationException e){log("AUDIT_CANCELLED (remaining cases NOT_RUN)");return b.toString();}
        finally{REPORT.remove();SINK.remove();STOP.remove();}
    }
    static String describe(Throwable e){
        StringBuilder b=new StringBuilder();
        for(int i=0;e!=null&&i<4;i++,e=e.getCause()){
            if(i>0)b.append(" <- ");
            b.append(e.getClass().getSimpleName());
            String m=e.getMessage();
            if(m!=null){m=m.replaceAll("[\\r\\n\\t]"," ");b.append(": ").append(m.substring(0,Math.min(400,m.length())));}
        }
        return b.toString();
    }
    private static boolean binding(String engine,String name){
        try{
            Class.forName(name,false,NativeCapabilityAudit.class.getClassLoader());
            log(engine+" BINDING_PRESENT "+name);
            return true;
        }catch(Throwable e){
            log(engine+" NOT_AVAILABLE "+describe(e));
            return false;
        }
    }
    private static final String TAG="IglaCapabilityQA";
    private static final String BASE="vless://bf000d23-0752-40b4-affe-68f7707a9661@127.0.0.1:443?security=tls&sni=example.org&type=tcp";
    interface Validator { void check(String config) throws Exception; }
    static boolean report(String engine,String name,Validator v,JSONObject root) throws Exception {
        checkpoint();try{v.check(root.toString());log(engine+" "+name+" NATIVE_ACCEPTED (not traffic verified)");return true;}
        catch(InvocationTargetException rejected){
            Throwable cause=rejected.getCause();
            if(cause instanceof Error)throw (Error)cause;
            log(engine+" "+name+" NATIVE_REJECTED "+describe(cause==null?rejected:cause));return false;
        }
    }
    static JSONObject outbound(JSONObject root) throws JSONException{return root.getJSONArray("outbounds").getJSONObject(0);}
    static JSONObject copy(JSONObject root) throws JSONException{return new JSONObject(root.toString());}
    private static void auditGenerated(String engine,boolean xray,Validator validator) throws Exception {
        String key=java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[]{
            1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32});
        String head="vless://bf000d23-0752-40b4-affe-68f7707a9661@127.0.0.1:443?";
        String reality=head+"security=reality&sni=example.org&type=tcp&pbk="+key+"&sid=01&flow=xtls-rprx-vision";
        String[][] fixtures={
            {"baseline.vless",BASE},
            {"vmess","vmess://"+java.util.Base64.getEncoder().encodeToString(("{\"v\":\"2\",\"add\":\"127.0.0.1\",\"port\":\"443\",\"id\":\"bf000d23-0752-40b4-affe-68f7707a9661\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"tcp\"}").getBytes(java.nio.charset.StandardCharsets.UTF_8))},
            {"trojan","trojan://fixture@127.0.0.1:443?security=tls&sni=example.org"},
            {"ss","ss://aes-128-gcm:fixture@127.0.0.1:443"},
            {"socks","socks://fixture:fixture@127.0.0.1:443"},
            {"tls.utls",BASE+"&fp=chrome"},
            {"tls.fragment",BASE+"&tlsFragment=true&tlsFragmentFallbackDelay=500ms"},
            {"tls.record_fragment",BASE+"&tlsRecordFragment=true"},
            {"finalmask.maxSplit",BASE+"&fragmentPackets=tlshello&fragmentMaxSplit=2-4"},
            {"socket.tcpOptions",BASE+"&socketTcpFastOpen=true&socketTcpMptcp=true&socketKeepAliveIdle=60&socketKeepAliveInterval=30"},
            {"tls.pin",BASE+"&pcs=0000000000000000000000000000000000000000000000000000000000000000"},
            {"ws",head+"type=ws&security=tls&sni=example.org&path=%2Fws"},
            {"httpupgrade",head+"type=httpupgrade&security=tls&sni=example.org&path=%2Fqa"},
            {"h2",head+"type=http&security=tls&sni=example.org&path=%2Fqa"},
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
            {"xhttp.packet",head+"type=xhttp&security=tls&sni=example.org&path=%2Fqa&mode=packet-up"},
            {"xhttp.stream",head+"type=xhttp&security=tls&sni=example.org&path=%2Fqa&mode=stream-up"},
            {"mkcp.noise",head+"type=kcp&security=none&noiseLength=16-32&noiseDelay=1-2"},
            {"mkcp.seed",head+"type=kcp&security=none&seed=qa&mtu=1350"},
            {"hy2.salamander","hy2://fixture@127.0.0.1:443?sni=example.org&obfs=salamander&obfs-password=fixture"},
            {"hy2.hopping","hy2://fixture@127.0.0.1:443?sni=example.org&mport=443-444&hopInterval=10s"},
            {"hy2.bandwidth","hy2://fixture@127.0.0.1:443?sni=example.org&upmbps=10&downmbps=20"},
            {"tuic","tuic://bf000d23-0752-40b4-affe-68f7707a9661:fixture@127.0.0.1:443?sni=example.org&congestion_control=bbr&udp_relay_mode=native"}
        };
        for(String[] fixture:fixtures){
            checkpoint();
            try{
            Profile profile=Profile.parse(fixture[1]);
            CapabilityRegistry.Compiler compiler=xray?XrayConfig::createProbe:SingBoxConfig::create;
            CapabilityRegistry.Audit audit=CapabilityRegistry.inspect(profile,compiler);
            for(java.util.Map.Entry<String,CapabilityRegistry.Status> field:audit.fields.entrySet())
                log(engine+" "+fixture[0]+" "+field.getKey()+" "+field.getValue().name());
            String config;
            try{config=compiler.compile(profile);}
            catch(XrayConfig.InvalidProfile rejected){log(engine+" "+fixture[0]+" WRAPPER_REJECTED");continue;}
            try(XrayScanProxy inlet=new XrayScanProxy()){
                JSONObject nativeConfig=new JSONObject(inlet.configureStandalone(config,xray));
                if(report(engine,fixture[0],validator,nativeConfig)) ExtendedCapabilityMatrix.generated(engine,fixture[0],validator,nativeConfig);
            }
            }catch(java.util.concurrent.CancellationException e){throw e;}catch(IllegalStateException cleanup){throw cleanup;}catch(Exception e){log(engine+" "+fixture[0]+" FIXTURE_ERROR "+e.getClass().getSimpleName());}
        }
    }
    public void singBoxNativeParser() throws Exception {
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
        ExtendedCapabilityMatrix.run("sing-box",false,validator);
        auditGenerated("sing-box",false,validator);
    }
    public void xrayNativeStartup(Context context) throws Exception {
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
                if(!Boolean.TRUE.equals(controller.getClass().getMethod("getIsRunning").invoke(controller)))throw new InvocationTargetException(new IllegalArgumentException("Native controller did not start"));
            }finally{
                try{stop.invoke(controller);}
                catch(InvocationTargetException cleanup){throw new IllegalStateException("Native cleanup failed",cleanup);}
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
        ExtendedCapabilityMatrix.run("Xray",true,validator);
        auditGenerated("Xray",true,validator);
    }
}
