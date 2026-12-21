package pro.igla.vpn;

import org.json.*;
import java.util.*;
import java.util.regex.*;
import java.util.function.Consumer;

/** Runtime compatibility policy: never downgrade authentication, TLS trust or routing. */
final class ParameterCompatibility {
    private ParameterCompatibility(){}
    interface Validator { void check(String config) throws Exception; }
    private static final Pattern UNKNOWN=Pattern.compile("outbounds\\[(\\d+)\\]\\.([A-Za-z0-9_.]+):\\s*json: unknown field \"([A-Za-z0-9_]+)\"");
    private static final String[] SING_OPTIONAL={
        "tls.ktls","tls.reality.spider_x","tls.fragment","tls.record_fragment","tls.fragment_fallback_delay",
        "tcp_fast_open","tcp_multi_path","tcp_keep_alive","tcp_keep_alive_interval","connect_timeout",
        "reuse_addr","udp_fragment","fallback_delay","disable_mtu_discovery","recv_window","recv_window_conn",
        "multiplex.max_connections","multiplex.min_streams","multiplex.max_streams","multiplex.padding",
        "transport.max_early_data","transport.early_data_header_name","transport.idle_timeout","transport.ping_timeout",
        "transport.permit_without_stream","idle_session_check_interval","idle_session_timeout","min_idle_session",
        "heartbeat","hop_interval","up_mbps","down_mbps","congestion_control"
    };
    private static final String[] XRAY_OPTIONAL={
        "streamSettings.sockopt.tcpFastOpen","streamSettings.sockopt.tcpKeepAliveIdle",
        "streamSettings.sockopt.tcpKeepAliveInterval","streamSettings.sockopt.tcpUserTimeout",
        "streamSettings.sockopt.tcpMaxSeg","streamSettings.sockopt.tcpWindowClamp",
        "streamSettings.sockopt.tcpMptcp","streamSettings.sockopt.tcpNoDelay",
        "streamSettings.sockopt.tcpCongestion","streamSettings.sockopt.tcpFastOpenQueueLength","streamSettings.sockopt.tcpKeepAliveCount",
        "streamSettings.wsSettings.ed","streamSettings.wsSettings.maxEarlyData","streamSettings.wsSettings.earlyDataHeaderName","streamSettings.wsSettings.heartbeatPeriod","streamSettings.grpcSettings.idle_timeout",
        "streamSettings.grpcSettings.health_check_timeout","streamSettings.grpcSettings.permit_without_stream",
        "streamSettings.xhttpSettings.scMaxEachPostBytes","streamSettings.xhttpSettings.scMinPostsIntervalMs",
        "streamSettings.xhttpSettings.scMaxBufferedPosts","streamSettings.xhttpSettings.scStreamUpServerSecs",
        "streamSettings.xhttpSettings.xPaddingBytes","streamSettings.xhttpSettings.serverMaxHeaderBytes","streamSettings.xhttpSettings.noGRPCHeader","streamSettings.xhttpSettings.noSSEHeader","streamSettings.kcpSettings.mtu",
        "streamSettings.kcpSettings.tti","streamSettings.kcpSettings.uplinkCapacity",
        "streamSettings.kcpSettings.downlinkCapacity","streamSettings.kcpSettings.congestion",
        "streamSettings.kcpSettings.readBufferSize","streamSettings.kcpSettings.writeBufferSize",
        "streamSettings.kcpSettings.cwndMultiplier","streamSettings.kcpSettings.maxSendingWindow","mux.enabled","mux.concurrency","mux.xudpConcurrency"
    };
    static String[] xrayPaths(){return XRAY_OPTIONAL.clone();}
    static void importNativeVmess(JSONObject vm,Map<String,String> query,boolean xray){
        String prefix=xray?"xray.":"singbox.";
        for(Iterator<String> keys=vm.keys();keys.hasNext();){
            String key=keys.next();
            if(key.startsWith(prefix)||Arrays.asList(xray?XRAY_OPTIONAL:SING_OPTIONAL).contains(key))
                query.put(key,vm.optString(key));
        }
    }
    static Object get(JSONObject root,String path){
        String[] parts=path.split("\\.");JSONObject current=root;
        for(int i=0;i<parts.length-1;i++){current=current.optJSONObject(parts[i]);if(current==null)return null;}
        return current.opt(parts[parts.length-1]);
    }
    static boolean set(JSONObject root,String path,Object value,boolean requireParent)throws JSONException{
        String[] parts=path.split("\\.");JSONObject current=root;
        for(int i=0;i<parts.length-1;i++){
            JSONObject next=current.optJSONObject(parts[i]);
            if(next==null){if(requireParent||current.has(parts[i]))return false;next=new JSONObject();current.put(parts[i],next);}
            current=next;
        }
        if(value==null)current.remove(parts[parts.length-1]);else current.put(parts[parts.length-1],value);
        return true;
    }
    static void apply(JSONObject outbound,Map<String,String> query,boolean xray)throws JSONException,XrayConfig.InvalidProfile{
        String prefix=xray?"xray.":"singbox.";
        String[] paths=xray?XRAY_OPTIONAL:SING_OPTIONAL;
        for(Map.Entry<String,String> item:query.entrySet()){
            String key=item.getKey();String path=null;
            if(key.startsWith(prefix)){
                path=key.substring(prefix.length());
                if(!Arrays.asList(paths).contains(path))throw new XrayConfig.InvalidProfile("Не разрешён дополнительный параметр "+prefix+safePath(path));
            }else{
                for(String option:paths){
                    if(key.equals(option)||(key.equals(option.substring(option.lastIndexOf('.')+1))&&option.startsWith(xray?"streamSettings.sockopt.":"~"))){path=option;break;}
                }
                if(path==null)continue;
            }
            Object value=parse(item.getValue());
            // An existing generated value may only be replaced by an explicitly scoped field.
            if(!key.startsWith(prefix)&&get(outbound,path)!=null)continue;
            if(!set(outbound,path,value,true)){
                // sockopt may be absent on otherwise compatible streams.
                if(xray&&path.startsWith("streamSettings.sockopt.")&&outbound.optJSONObject("streamSettings")!=null)
                    set(outbound,path,value,false);
                else throw new XrayConfig.InvalidProfile("Параметр требует активный раздел: "+safePath(path));
            }
        }
    }
    private static Object parse(String raw)throws JSONException{
        if(raw==null||raw.length()>4096)throw new JSONException("invalid value");
        if(raw.equals("true")||raw.equals("false")||raw.matches("-?\\d+(?:\\.\\d+)?")||raw.startsWith("[")||raw.startsWith("{")||raw.startsWith("\"")){
            JSONTokener tokener=new JSONTokener(raw);Object value=tokener.nextValue();
            if(tokener.nextClean()!=0||value==JSONObject.NULL)throw new JSONException("invalid value");
            return value;
        }
        return raw;
    }
    private static String safePath(String path){return path.matches("[A-Za-z0-9_.]{1,160}")?path:"[некорректное имя]";}
    static String sanitizeSingBox(String original,Validator validator,Consumer<String> journal)throws Exception {
        JSONObject config=new JSONObject(original);String candidate=original;
        Set<String> removed=new HashSet<>();
        for(int attempt=0;attempt<=32;attempt++){
            try{validator.check(candidate);return candidate;}
            catch(Exception rejected){
                Matcher match=null;
                for(Throwable e=rejected;e!=null;e=e.getCause()){
                    Matcher m=UNKNOWN.matcher(String.valueOf(e.getMessage()));if(m.find()){match=m;break;}
                }
                if(match==null){
                    Matcher field=null;
                    for(Throwable e=rejected;e!=null;e=e.getCause()){
                        Matcher m=Pattern.compile("(?:outbounds|endpoints)\\[\\d+\\]\\.([A-Za-z0-9_.]+):").matcher(String.valueOf(e.getMessage()));
                        if(m.find()){field=m;break;}
                    }
                    journal.accept("sing-box · конфигурация отклонена"+(field==null?"":" · "+safePath(field.group(1)))+" · параметр не удалён; исходный профиль сохранён");
                    throw rejected;
                }
                int index=Integer.parseInt(match.group(1));String path=match.group(2),leaf=match.group(3);
                String full="outbounds["+index+"]."+path;
                JSONArray list=config.optJSONArray("outbounds");JSONObject out=list==null?null:list.optJSONObject(index);
                if(attempt==32||out==null||!"proxy".equals(out.optString("tag"))
                    ||!path.substring(path.lastIndexOf('.')+1).equals(leaf)||!Arrays.asList(SING_OPTIONAL).contains(path)
                    ||get(out,path)==null||!removed.add(full)){
                    journal.accept("sing-box · неизвестный параметр "+safePath(path)+" · не удалён (защищён или не классифицирован)");
                    throw rejected;
                }
                set(out,path,null,true);candidate=config.toString();
                journal.accept("sing-box · неподдерживаемый параметр "+full+" · исключён только из конфигурации запуска");
            }
        }
        throw new IllegalStateException("sing-box compatibility retry limit");
    }
}
