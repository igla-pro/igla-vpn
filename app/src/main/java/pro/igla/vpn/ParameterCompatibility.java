package pro.igla.vpn;

import org.json.*;
import java.util.*;
import java.util.regex.*;
import java.util.function.Consumer;

/** Runtime compatibility policy: never downgrade authentication, TLS trust or routing. */
final class ParameterCompatibility {
    private ParameterCompatibility(){}
    interface Validator { void check(String config) throws Exception; }
    // A field may be reported either by its full path or by its parent and leaf.
    private static final Pattern FIELD_PATH=Pattern.compile(
        "(outbounds?|endpoints?)\\[(\\d{1,6})\\]((?:\\.[A-Za-z0-9_-]+|\\[\\d{1,6}\\])*)\\s*:");
    private static final Pattern UNKNOWN=Pattern.compile(
        "(?i)\\b(?:unknown|unrecognized|unsupported)\\s+(?:field|option)\\s*[:=]?\\s*[\"'`]([A-Za-z0-9_-]{1,96})[\"'`]");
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
    private static final Pattern PATH_TOKEN=Pattern.compile("\\.([A-Za-z0-9_-]+)|\\[(\\d{1,6})\\]");
    // Do not guess about security-sensitive options. An unknown optional field
    // is removable regardless of whether it appeared in the old inventory.
    private static boolean protectedField(List<String> path){
        if(path.isEmpty())return true;
        String leaf=path.get(path.size()-1).toLowerCase(Locale.ROOT);
        // Known authentication, peer identity, TLS trust, transport identity,
        // and egress policy must never be silently downgraded.
        if("enabled".equals(leaf)&&path.stream().anyMatch(s->Arrays.asList("tls","reality","utls","ech").contains(s.toLowerCase(Locale.ROOT))))return true;
        if(leaf.matches(".*(?:password|passwd|secret|credential|certificate|private_key|public_key|shared_key|pre_shared|auth|token|fingerprint|verify|pinning).*"))return true;
        if(Arrays.asList("type","tag","server","server_port","address","port","uuid","username","user","method",
                "security","tls","reality","utls","ech","insecure","server_name","disable_sni",
                "short_id","flow","encryption","network","transport","path","headers","host","service_name",
                "alpn","min_version","max_version","cipher_suites","detour","bind_interface","inet4_bind_address",
                "inet6_bind_address","routing_mark","domain_resolver","domain_strategy","network_strategy",
                "network_type","fallback_network_type","peers","allowed_ips","reserved","local_address",
                "obfs","plugin","plugin_opts","packet_encoding").contains(leaf))return true;
        return false;
    }
    private static final class FieldError {
        final String section,rawPath,leaf;final int index;final List<String> path;
        FieldError(String section,int index,String rawPath,String leaf,List<String> path){
            this.section=section;this.index=index;this.rawPath=rawPath;this.leaf=leaf;this.path=path;
        }
        String full(){return section+"["+index+"]"+rawPath;}
    }
    private static FieldError unknownField(Throwable failure){
        Set<Throwable> seen=Collections.newSetFromMap(new IdentityHashMap<>());
        for(Throwable e=failure;e!=null&&seen.add(e);e=e.getCause()){
            String message=String.valueOf(e.getMessage());
            Matcher field=FIELD_PATH.matcher(message);
            while(field.find()){
                // Match the explicit unknown-field error in the same diagnostic
                // segment, not an unrelated exception elsewhere in the cause chain.
                int next=message.indexOf('\n',field.end());if(next<0)next=message.length();
                Matcher unknown=UNKNOWN.matcher(message.substring(field.end(),next));
                if(!unknown.find())continue;
                String suffix=field.group(3),leaf=unknown.group(1);
                List<String> segments=new ArrayList<>();
                Matcher tokens=PATH_TOKEN.matcher(suffix);
                while(tokens.find())segments.add(tokens.group(1)!=null?tokens.group(1):"["+tokens.group(2)+"]");
                if(segments.isEmpty()||!leaf.equals(segments.get(segments.size()-1))){
                    suffix+="."+leaf;segments.add(leaf);
                }
                String section=field.group(1);
                if(!section.endsWith("s"))section+="s";
                return new FieldError(section,Integer.parseInt(field.group(2)),suffix,leaf,segments);
            }
        }
        return null;
    }
    private static String unknownLeaf(Throwable failure){
        Set<Throwable> seen=Collections.newSetFromMap(new IdentityHashMap<>());
        for(Throwable e=failure;e!=null&&seen.add(e);e=e.getCause()){
            Matcher match=UNKNOWN.matcher(String.valueOf(e.getMessage()));
            if(match.find())return match.group(1);
        }
        return null;
    }
    private static void findLeaf(Object value,String prefix,String leaf,List<String> matches,int depth){
        if(depth>32||matches.size()>1)return;
        if(value instanceof JSONObject){
            JSONObject object=(JSONObject)value;
            for(Iterator<String> it=object.keys();it.hasNext();){
                String key=it.next();String path=prefix.isEmpty()?key:prefix+"."+key;
                if(leaf.equals(key))matches.add(path);
                if(matches.size()>1)return;
                findLeaf(object.opt(key),path,leaf,matches,depth+1);
            }
        }else if(value instanceof JSONArray){
            JSONArray array=(JSONArray)value;
            for(int i=0;i<array.length()&&matches.size()<2;i++)findLeaf(array.opt(i),prefix+"["+i+"]",leaf,matches,depth+1);
        }
    }
    private static FieldError resolveUniqueField(JSONObject config,Throwable failure){
        String leaf=unknownLeaf(failure);
        if(leaf==null)return null;
        List<String> matches=new ArrayList<>();
        findLeaf(config,"",leaf,matches,0);
        if(matches.size()!=1)return null;
        Matcher field=FIELD_PATH.matcher(matches.get(0)+":");
        if(!field.matches())return null;
        List<String> segments=new ArrayList<>();Matcher tokens=PATH_TOKEN.matcher(field.group(3));
        while(tokens.find())segments.add(tokens.group(1)!=null?tokens.group(1):"["+tokens.group(2)+"]");
        if(segments.isEmpty()||!leaf.equals(segments.get(segments.size()-1)))return null;
        return new FieldError(field.group(1),Integer.parseInt(field.group(2)),field.group(3),leaf,segments);
    }
    private static JSONObject locateParent(JSONObject root,FieldError field){
        JSONArray list=root.optJSONArray(field.section);
        JSONObject out=list==null?null:list.optJSONObject(field.index);
        // Only adapt the user's proxy/endpoint. Do not modify DNS, TUN,
        // internal SOCKS, direct routes, or any application-generated control.
        if(out==null||!"proxy".equals(out.optString("tag")))return null;
        Object current=out;
        for(int i=0;i<field.path.size()-1;i++){
            String segment=field.path.get(i);
            if(segment.startsWith("[")&&current instanceof JSONArray)
                current=((JSONArray)current).opt(Integer.parseInt(segment.substring(1,segment.length()-1)));
            else if(!segment.startsWith("[")&&current instanceof JSONObject)
                current=((JSONObject)current).opt(segment);
            else return null;
            if(current==null)return null;
        }
        return current instanceof JSONObject?(JSONObject)current:null;
    }
    // Native errors can contain passwords, URLs and server addresses. Record
    // native field names and error category, never rejected values.
    static String failureDiagnostic(Throwable failure){
        FieldError unknown=unknownField(failure);
        if(unknown!=null)return unknown.full()+": неизвестное поле "+unknown.leaf;
        String leaf=unknownLeaf(failure);
        if(leaf!=null)return "неизвестное поле "+leaf+" · точный путь не указан";
        Set<Throwable> seen=Collections.newSetFromMap(new IdentityHashMap<>());
        for(Throwable e=failure;e!=null&&seen.add(e);e=e.getCause()){
            String message=String.valueOf(e.getMessage());
            Matcher path=FIELD_PATH.matcher(message);
            if(!path.find())continue;
            String full=path.group(1)+"["+path.group(2)+"]"+path.group(3);
            String tail=message.substring(path.end()).toLowerCase(Locale.ROOT);
            String category=tail.contains("cannot unmarshal")?"неверный тип JSON":
                tail.contains("unknown transport")?"неизвестный транспорт":
                tail.contains("unknown outbound")?"неизвестный протокол":
                tail.contains("invalid")?"недопустимое значение":
                tail.contains("missing")||tail.contains("required")?"отсутствует обязательное поле":
                tail.contains("unsupported")?"неподдерживаемое значение/опция":"ошибка проверки поля";
            Matcher feature=Pattern.compile("(?i)\\b(?:utls|reality|tls|ech|quic|grpc|wireguard|hysteria2|multiplex|mux|websocket|fragment|record_fragment|packet_encoding|flow|alpn|cipher|certificate)\\b").matcher(tail);
            return full+": "+category+(feature.find()?" · "+feature.group():"");
        }
        return Checks.reason(failure)+" · точный путь параметра ядром не указан";
    }
    static String sanitizeSingBox(String original,Validator validator,Consumer<String> journal)throws Exception {
        JSONObject config=new JSONObject(original);String candidate=original;
        Set<String> removed=new HashSet<>();
        for(int attempt=0;attempt<=128;attempt++){
            try{validator.check(candidate);return candidate;}
            catch(Exception rejected){
                FieldError field=unknownField(rejected);
                if(field==null)field=resolveUniqueField(config,rejected);
                if(field==null){
                    journal.accept("sing-box · конфигурация отклонена · "+failureDiagnostic(rejected)+" · исходный профиль сохранён");
                    throw rejected;
                }
                String full=field.full();
                JSONObject parent=locateParent(config,field);
                if(attempt==128||parent==null||protectedField(field.path)||!parent.has(field.leaf)||!removed.add(full)){
                    journal.accept("sing-box · неизвестный параметр "+full+" · не удалён (защищён, не найден или предел повторов)");
                    throw rejected;
                }
                parent.remove(field.leaf);candidate=config.toString();
                journal.accept("sing-box · неподдерживаемый параметр "+full+" · исключён только из конфигурации запуска");
            }
        }
        throw new IllegalStateException("sing-box compatibility retry limit");
    }
}
