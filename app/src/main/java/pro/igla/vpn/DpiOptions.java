package pro.igla.vpn;

import java.util.*;
import org.json.*;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

/** Declarative client options supported by the locked Xray/sing-box bundle.
 * Never accept scripts, arbitrary routes, download targets, local files or listeners. */
final class DpiOptions {
    private DpiOptions(){}
    static final String PACKETS="tlshello", LENGTH="100-200", INTERVAL="0", NOISE_LENGTH="32-64", NOISE_DELAY="0";
    static final String[] SERVER_FIELDS={"fragmentPackets","fragmentLength","fragmentInterval","noiseLength","noiseDelay","ech","fragmentMaxSplit","tlsFragment","tlsRecordFragment","tlsFragmentFallbackDelay","socketTcpFastOpen","socketTcpMptcp","socketKeepAliveIdle","socketKeepAliveInterval"};
    static boolean hasFragment(Map<String,String> q){return q.containsKey("fragmentPackets")||q.containsKey("fragmentLength")||q.containsKey("fragmentInterval")||q.containsKey("fragmentMaxSplit");}
    static boolean hasNoise(Map<String,String> q){return q.containsKey("noiseLength")||q.containsKey("noiseDelay");}
    static final class RangeError extends IllegalArgumentException {
        RangeError(String message){super(message);}
    }
    static String range(String value,int min,int max,String label){
        String v=value==null?"":value.trim();
        if(!v.matches("[0-9]{1,9}(-[0-9]{1,9})?"))throw new RangeError(label+": неверный диапазон");
        String[] p=v.split("-");int a=Integer.parseInt(p[0]),b=p.length==1?a:Integer.parseInt(p[1]);
        if(a<min||b>max||a>b)throw new RangeError(label+": диапазон вне допустимых границ");
        return a==b?String.valueOf(a):a+"-"+b;
    }
    static String packets(String p){
        if("tlshello".equals(p))return p;
        if("all".equals(p))return p;
        return range(p,1,64,"Fragment: пакеты");
    }
    static JSONObject frag(String packets,String length,String delay) throws JSONException {
        String p=packets(packets);
        return new JSONObject().put("packets","all".equals(p)?"":p)
                .put("length",range(length,1,16384,"Fragment: длина"))
                .put("delay",range(delay,0,1000,"Fragment: интервал"));
    }
    static JSONObject noise(String length,String delay) throws JSONException {
        return new JSONObject().put("noise",new JSONArray().put(new JSONObject()
                .put("rand",range(length,1,1400,"Noise: размер"))
                .put("delay",range(delay,0,1000,"Noise: интервал"))));
    }
    private static void keys(JSONObject obj,String... allowed) throws XrayConfig.InvalidProfile {
        Set<String> set=new HashSet<>(Arrays.asList(allowed));
        for(Iterator<String> it=obj.keys();it.hasNext();){
            String key=it.next();
            if(!set.contains(key))throw new XrayConfig.InvalidProfile("Неподдерживаемое расширение транспорта · "+(key.matches("[A-Za-z][A-Za-z0-9_]{0,31}")?key:"неизвестное поле"));
        }
    }
    private static JSONObject object(String raw) throws JSONException,XrayConfig.InvalidProfile {
        if(raw.length()>16384)throw new XrayConfig.InvalidProfile("Слишком большой параметр транспорта");
        try{return new JSONObject(raw);}
        catch(JSONException invalid){throw new XrayConfig.InvalidProfile("Некорректный JSON дополнительных параметров транспорта");}
    }
    static boolean tcp(String network){return Arrays.asList("tcp","raw","ws","grpc","httpupgrade","xhttp").contains(network);}
    static boolean udp(String network){return Arrays.asList("kcp","mkcp","hysteria").contains(network);}
    static void mask(JSONObject stream,String category,String type,JSONObject settings) throws JSONException,XrayConfig.InvalidProfile {
        JSONObject fm=stream.optJSONObject("finalmask");if(fm==null){fm=new JSONObject();stream.put("finalmask",fm);}
        JSONArray masks=fm.optJSONArray(category);if(masks==null){masks=new JSONArray();fm.put(category,masks);}
        for(int i=0;i<masks.length();i++)if(type.equals(masks.getJSONObject(i).optString("type")))
            throw new XrayConfig.InvalidProfile("Конфликт параметров маски транспорта");
        masks.put(new JSONObject().put("type",type).put("settings",settings));
    }
    static boolean hasMask(JSONObject stream,String cat,String type){
        JSONObject fm=stream.optJSONObject("finalmask");JSONArray masks=fm==null?null:fm.optJSONArray(cat);
        if(masks!=null)for(int i=0;i<masks.length();i++){JSONObject m=masks.optJSONObject(i);if(m!=null&&type.equals(m.optString("type")))return true;}
        return false;
    }
    static void applyXray(JSONObject stream,Map<String,String> q) throws JSONException,XrayConfig.InvalidProfile {
        String net=stream.optString("network"),sec=stream.optString("security");
        if(q.containsKey("fm")){
            JSONObject fm=object(q.get("fm"));keys(fm,"tcp","udp");
            if("xhttp".equals(net)&&fm.has("tcp")&&(q.getOrDefault("alpn","").contains("h3")||!q.getOrDefault("alpn","").contains("h2")))
                throw new XrayConfig.InvalidProfile("XHTTP: TCP-маска требует явно заданный HTTP/2");
            for(String category:new String[]{"tcp","udp"})if(fm.has(category)){
                if(("tcp".equals(category)&&!tcp(net))||("udp".equals(category)&&!udp(net)))
                    throw new XrayConfig.InvalidProfile("FinalMask несовместим с транспортом");
                JSONArray list=fm.getJSONArray(category);
                if(list.length()<1||list.length()>4)throw new XrayConfig.InvalidProfile("FinalMask: число масок");
                for(int i=0;i<list.length();i++){
                    JSONObject entry=list.getJSONObject(i);keys(entry,"type","settings");
                    String type=entry.getString("type");JSONObject settings=entry.getJSONObject("settings");
                    if("tcp".equals(category)&&"fragment".equals(type)){
                        keys(settings,"packets","length","delay","interval","maxSplit");
                        if(settings.has("interval")){
                            String interval=range(settings.getString("interval"),0,1000,"Fragment: interval");
                            if(settings.has("delay")&&!interval.equals(range(settings.getString("delay"),0,1000,"Fragment: delay")))
                                throw new XrayConfig.InvalidProfile("Fragment: конфликт interval и delay");
                            settings.put("delay",interval);
                        }
                        String p=settings.optString("packets","tlshello");
                        if(p.isEmpty())p="all";
                        if(p.equals("tlshello")&&!Arrays.asList("tls","reality").contains(sec))
                            throw new XrayConfig.InvalidProfile("Fragment: требуется TLS/REALITY");
                        String split=settings.has("maxSplit")?range(settings.getString("maxSplit"),1,64,"Fragment: maxSplit"):null;
                        settings=frag(p,settings.getString("length"),settings.optString("delay","0"));
                        if(split!=null)settings.put("maxSplit",split);
                    }else if("udp".equals(category)&&"noise".equals(type)){
                        keys(settings,"noise");JSONArray items=settings.getJSONArray("noise");
                        if(items.length()<1||items.length()>4)throw new XrayConfig.InvalidProfile("Noise: число датаграмм");
                        JSONArray validated=new JSONArray();
                        for(int j=0;j<items.length();j++){
                            JSONObject item=items.getJSONObject(j);keys(item,"rand","delay");
                            validated.put(noise(item.getString("rand"),item.optString("delay","0")).getJSONArray("noise").getJSONObject(0));
                        }
                        settings=new JSONObject().put("noise",validated);
                    }else if("udp".equals(category)&&"salamander".equals(type)&&"hysteria".equals(net)){
                        keys(settings,"password");String password=settings.getString("password");
                        if(password.isEmpty()||password.length()>1024)throw new XrayConfig.InvalidProfile("Salamander: пароль");
                        settings=new JSONObject().put("password",password);
                    }else if("udp".equals(category)&&"mkcp-legacy".equals(type)&&Arrays.asList("kcp","mkcp").contains(net)){
                        keys(settings,"header","value");
                        String header=settings.optString("header",""),value=settings.optString("value","");
                        if(!Arrays.asList("","dns","srtp","utp","wechat","dtls","wireguard").contains(header)||value.length()>1024)
                            throw new XrayConfig.InvalidProfile("mKCP: неверная legacy-маска");
                        settings=new JSONObject().put("header",header).put("value",value);
                    }else throw new XrayConfig.InvalidProfile("FinalMask: тип маски не поддержан текущей интеграцией");
                    mask(stream,category,type,settings);
                }
            }
        }
        if(hasFragment(q)){
            if(!tcp(net)||!Arrays.asList("tls","reality").contains(sec)||"xhttp".equals(net))
                throw new XrayConfig.InvalidProfile("Fragment: требуется TCP TLS/REALITY");
            JSONObject settings=frag(q.getOrDefault("fragmentPackets",PACKETS),q.getOrDefault("fragmentLength",LENGTH),q.getOrDefault("fragmentInterval",INTERVAL));
            if(q.containsKey("fragmentMaxSplit"))settings.put("maxSplit",range(q.get("fragmentMaxSplit"),1,64,"Fragment: maxSplit"));
            mask(stream,"tcp","fragment",settings);
        }
        if(hasNoise(q)){
            if(!udp(net))throw new XrayConfig.InvalidProfile("Noise: требуется UDP-транспорт");
            mask(stream,"udp","noise",noise(q.getOrDefault("noiseLength",NOISE_LENGTH),q.getOrDefault("noiseDelay",NOISE_DELAY)));
        }
    }
    static String ech(String value) throws XrayConfig.InvalidProfile {
        try{
            if(value.length()>12000)throw new IllegalArgumentException();
            String raw=value.replace("-----BEGIN ECH CONFIGS-----","").replace("-----END ECH CONFIGS-----","").replaceAll("\\s+","");
            byte[] bytes=Base64.getDecoder().decode(raw.replace('-','+').replace('_','/'));
            if(bytes.length<6||((bytes[0]&255)*256+(bytes[1]&255))!=bytes.length-2)throw new IllegalArgumentException();
            return Base64.getEncoder().encodeToString(bytes);
        }catch(IllegalArgumentException e){throw new XrayConfig.InvalidProfile("ECH: требуется корректный ECHConfigList (Base64)");}
    }
    static String echPem(String value) throws XrayConfig.InvalidProfile {
        return "-----BEGIN ECH CONFIGS-----\n"+ech(value)+"\n-----END ECH CONFIGS-----\n";
    }
    static void xhttp(JSONObject options,Map<String,String> q) throws JSONException,XrayConfig.InvalidProfile {
        String[] ranges={"xPaddingBytes","scMaxEachPostBytes","scMinPostsIntervalMs","scStreamUpServerSecs","sessionIDLength","uplinkChunkSize"};
        String[] ints={"scMaxBufferedPosts","serverMaxHeaderBytes"};
        String[] bools={"noGRPCHeader","noSSEHeader","xPaddingObfsMode"};
        String[] strings={"xPaddingKey","xPaddingHeader","xPaddingPlacement","xPaddingMethod","uplinkHTTPMethod","sessionIDPlacement","sessionIDKey","sessionIDTable","seqPlacement","seqKey","uplinkDataPlacement","uplinkDataKey"};
        Set<String> known=new HashSet<>();for(String[] group:new String[][]{ranges,ints,bools,strings})known.addAll(Arrays.asList(group));
        known.addAll(Arrays.asList("xmux","routing","host","path","mode"));
        String rawExtra=q.get("extra");
        JSONObject extra=rawExtra==null||rawExtra.trim().isEmpty()||"null".equals(rawExtra.trim())?new JSONObject():object(rawExtra);
        // Complete Xray exports contain optional settings serialized as JSON null.
        // Do not enable a secondary transport or arbitrary headers implicitly.
        for(String key:new String[]{"headers","downloadSettings","h2Params","extra"}){
            if(extra.has(key)&&extra.isNull(key))extra.remove(key);
        }
        for(Iterator<String> it=extra.keys();it.hasNext();){
            String key=it.next();
            if(!known.contains(key)){
                String field=key.matches("[A-Za-z][A-Za-z0-9_]{0,31}")?key:"неизвестное поле";
                throw new XrayConfig.InvalidProfile("XHTTP: неподдерживаемый параметр extra · "+field);
            }
        }
        // Locked Xray's SplitHTTPConfig gives outer host/path/mode priority over
        // extra. Some exporters duplicate them (including auto vs packet-up).
        // Accept the duplication and flatten only these known scalar fields.
        for(String key:new String[]{"host","path","mode"}){
            Object nested=extra.opt(key);
            if(nested==null||JSONObject.NULL.equals(nested))continue;
            if(!(nested instanceof String)||nested.toString().length()>("path".equals(key)?4096:255)
                    ||nested.toString().matches("(?s).*\\p{Cc}.*"))
                throw new XrayConfig.InvalidProfile("XHTTP: неверный параметр "+key);
            if(!q.containsKey(key)&&!nested.toString().isEmpty())options.put(key,nested);
        }
        // Some exporters encode the whole path twice. Recover a leading slash
        // only when the first decoding still leaves a leading %2F; ordinary
        // paths (including intentionally escaped components) are left untouched.
        String path=options.optString("path","");
        if(path.regionMatches(true,0,"%2F",0,3)){
            try{
                String decoded=decode(path);
                if(decoded.startsWith("/")&&decoded.length()<=4096&&!decoded.matches("(?s).*\\p{Cc}.*"))
                    options.put("path",decoded);
                else throw new IllegalArgumentException();
            }catch(IllegalArgumentException invalid){
                throw new XrayConfig.InvalidProfile("XHTTP: неверное кодирование path");
            }
        }
        String mode=options.optString("mode","auto");
        if(!Arrays.asList("auto","packet-up","stream-up","stream-one").contains(mode))
            throw new XrayConfig.InvalidProfile("Режим XHTTP не поддерживается");
        for(String key:known){
            if(Arrays.asList("routing","host","path","mode").contains(key))continue; // routing is metadata only
            Object v=extra.opt(key);
            if(q.containsKey(key)){
                if(v!=null&&!v.toString().equals(q.get(key)))throw new XrayConfig.InvalidProfile("XHTTP: конфликт параметров");
                v="xmux".equals(key)?object(q.get(key)):q.get(key);
            }
            if(v==null||JSONObject.NULL.equals(v))continue;
            if(Arrays.asList(ranges).contains(key)){
                int max="sessionIDLength".equals(key)?128: "xPaddingBytes".equals(key)?16384: 16777216;
                options.put(key,range(v.toString(),"xPaddingBytes".equals(key)?1:0,max,"XHTTP: диапазон"));
            }else if(Arrays.asList(ints).contains(key)){
                String n=range(v.toString(),0,16777216,"XHTTP: число");
                if(n.contains("-"))throw new XrayConfig.InvalidProfile("XHTTP: ожидается число");
                options.put(key,Integer.parseInt(n));
            }else if(Arrays.asList(bools).contains(key)){
                if(!Arrays.asList("true","false","1","0").contains(v.toString()))throw new XrayConfig.InvalidProfile("XHTTP: ожидается логическое значение");
                options.put(key,"true".equals(v.toString())||"1".equals(v.toString()));
            }else if("xmux".equals(key)){
                if(!(v instanceof JSONObject))throw new XrayConfig.InvalidProfile("XHTTP: неверный XMUX");
                JSONObject src=(JSONObject)v, mux=new JSONObject();
                keys(src,"maxConnections","maxConcurrency","cMaxReuseTimes","hMaxRequestTimes","hMaxReusableSecs","hKeepAlivePeriod");
                for(Iterator<String> it=src.keys();it.hasNext();){
                    String k=it.next(), n=range(src.get(k).toString(),0,86400,"XMUX: диапазон");
                    // The core accepts concurrency or connections (but not both).
                    // Explicit zero is the same as absence.
                    if("maxConcurrency".equals(k)&&"0".equals(n))continue;
                    if("hKeepAlivePeriod".equals(k)){
                        if(n.contains("-"))throw new XrayConfig.InvalidProfile("XMUX: ожидается число");
                        mux.put(k,Integer.parseInt(n));
                    }else mux.put(k,n);
                }
                if(!"0".equals(mux.optString("maxConcurrency","0"))
                        &&!"0".equals(mux.optString("maxConnections","0")))
                    throw new XrayConfig.InvalidProfile("XHTTP XMUX: maxConcurrency и maxConnections нельзя задавать одновременно");
                options.put(key,mux);
            }else {
                if(!(v instanceof String)||v.toString().length()>256||v.toString().matches("(?s).*\\p{Cc}.*"))
                    throw new XrayConfig.InvalidProfile("XHTTP: неверное текстовое значение");
                options.put(key,v);
            }
        }
    }
    static Map<String,String> serverValues(Profile p){
        Map<String,String> values=new LinkedHashMap<>();
        String raw=p.raw.split("#",2)[0];int i=raw.indexOf('?');
        if("vmess".equals(p.protocol)){
            try{
                String body=(i<0?raw:raw.substring(0,i)).substring(8);
                JSONObject vm=new JSONObject(new String(Base64.getDecoder().decode(body.replace('-','+').replace('_','/')),StandardCharsets.UTF_8));
                for(String field:SERVER_FIELDS)if(vm.has(field))values.put(field,vm.optString(field));
                for(String field:new String[]{"host","sni","serverName","alpn","type","net","fm","extra","cdnHttp","cdnMode"})
                    if(vm.has(field))values.put(field,vm.optString(field));
            }catch(Exception ignored){}
        }
        if(i>=0)for(String entry:raw.substring(i+1).split("&")){
            String[] parts=entry.split("=",2);if(parts.length==2) values.put(decode(parts[0]),decodeQueryValue(decode(parts[0]),parts[1]));
        }
        return values;
    }
    private static String decode(String s){try{return URLDecoder.decode(s.replace("+","%2B"),"UTF-8");}catch(Exception e){throw new IllegalArgumentException("Неверная ссылка");}}
    // Exporters use form encoding (+ for whitespace) for JSON options,
    // while other URI fields may contain a literal plus (e.g. credentials).
    static String decodeQueryValue(String key,String raw){
        String value=decode(raw);
        if("alpn".equals(key)){
            // ALPN is a list of protocol names, not an arbitrary URL or a secret.
            // Accept a second escaping layer only if it produces a well-formed list.
            if(value.matches("(?is).*%(2f|2c).*"))try{
                String decoded=decode(value);
                if(decoded.matches("[A-Za-z0-9._/-]+(?: *, *[A-Za-z0-9._/-]+)*"))return decoded;
            }catch(IllegalArgumentException ignored){}
            return value;
        }
        if(!Arrays.asList("extra","xmux","fm").contains(key)||jsonObject(value))return value;
        if(raw.indexOf('+')>=0){
            String form=formDecode(raw);
            if(jsonObject(form))return form;
        }
        // Some exporters percent-encode the complete JSON object twice.
        // Decode one additional layer only for structured options, never for
        // already-valid JSON (including literal percent/plus inside its strings).
        if(value.trim().matches("(?is)(?:%20|%09|%0a|%0d|\\+)*%7b.*")){
            try{
                String nested=decode(value);
                if(jsonObject(nested))return nested;
                if(value.indexOf('+')>=0){
                    String form=formDecode(value);
                    if(jsonObject(form))return form;
                }
            }catch(IllegalArgumentException ignored){}
        }
        return value;
    }
    private static boolean jsonObject(String value){
        if(value.length()>16384||!value.trim().startsWith("{"))return false;
        try{new JSONObject(value);return true;}catch(JSONException malformed){return false;}
    }
    private static String formDecode(String value){
        try{return URLDecoder.decode(value,"UTF-8");}
        catch(java.io.UnsupportedEncodingException impossible){throw new AssertionError(impossible);}
    }
    private static String encode(String s){try{return URLEncoder.encode(s,"UTF-8").replace("+","%20");}catch(Exception e){throw new IllegalArgumentException("Неверное значение");}}
    static Profile edit(Profile p,Map<String,String> values){
        String[] split=p.raw.split("#",2);String raw=split[0];int q=raw.indexOf('?');String head=q<0?raw:raw.substring(0,q);
        if("vmess".equals(p.protocol)){
            try{
                String body=head.substring(8);
                JSONObject vm=new JSONObject(new String(Base64.getDecoder().decode(body.replace('-','+').replace('_','/')),StandardCharsets.UTF_8));
                boolean changed=false;
                for(String key:values.keySet())if(vm.has(key)){vm.remove(key);changed=true;}
                if(changed)head="vmess://"+Base64.getUrlEncoder().withoutPadding().encodeToString(vm.toString().getBytes(StandardCharsets.UTF_8));
            }catch(Exception invalid){throw new IllegalArgumentException("Не удалось прочитать VMess");}
        }
        List<String> parts=new ArrayList<>();
        if(q>=0)for(String entry:raw.substring(q+1).split("&")){
            if(!entry.isEmpty()&&!values.containsKey(decode(entry.split("=",2)[0])))parts.add(entry);
        }
        for(Map.Entry<String,String> e:values.entrySet())if(!e.getValue().trim().isEmpty())parts.add(encode(e.getKey())+"="+encode(e.getValue().trim()));
        return Profile.parse(head+(parts.isEmpty()?"":"?"+String.join("&",parts))+(split.length==2?"#"+split[1]:""));
    }
}
