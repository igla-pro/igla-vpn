package pro.igla.vpn;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;

/** Compatibility retry for inactive or unsupported client-only share-link extensions.
 * The original Profile is never modified; the normal compiler remains strict.
 * Never guess a new transport, authentication or TLS policy. */
final class ProfileCompatibility {
    private ProfileCompatibility(){}
    static final class Retry {
        final Profile profile;
        final List<String> omitted;
        Retry(Profile profile,List<String> omitted){this.profile=profile;this.omitted=omitted;}
    }
    static Retry prepare(Profile p,boolean xray){
        if(!Arrays.asList("vless","vmess","trojan").contains(p.protocol))return null;
        try{
            Map<String,String> q=new LinkedHashMap<>();
            URI uri=URI.create(p.raw);
            String query=uri.getRawQuery();
            if(query!=null)for(String item:query.split("&")){
                String[] pair=item.split("=",2);
                if(pair.length!=2||pair[1].isEmpty())continue;
                String key=URLDecoder.decode(pair[0].replace("+","%2B"),"UTF-8");
                // Ambiguous duplicate source values must not be silently resolved.
                if(q.containsKey(key))return null;
                q.put(key,DpiOptions.decodeQueryValue(key,pair[1]));
            }
            TransportCompatibility.common(q);
            String net=q.getOrDefault("type","tcp");
            if("vmess".equals(p.protocol)){
                JSONObject vm=new JSONObject(new String(Base64.getDecoder().decode(
                    uri.getSchemeSpecificPart().substring(2).split("\\?",2)[0].replace('-','+').replace('_','/')),StandardCharsets.UTF_8));
                net=vm.optString("net","tcp").toLowerCase(Locale.ROOT);
                if(net.isEmpty())return null;
                for(String k:new String[]{"fm","extra","xmux","alpn","host","path","mode","security"}){
                    if(!vm.has(k)||vm.isNull(k)||vm.optString(k).isEmpty())continue;
                    if(q.containsKey(k)&&!q.get(k).equals(vm.optString(k)))return null;
                    q.put(k,vm.optString(k));
                }
                if(!vm.optString("tls").isEmpty())q.put("security",vm.optString("tls"));
            }
            if("websocket".equals(net))net="ws";
            if("splithttp".equals(net))net="xhttp";
            boolean tcp=Arrays.asList("tcp","raw","ws","grpc","httpupgrade","http","h2").contains(net);
            boolean nonQuic=tcp||("xhttp".equals(net)&&"h2".equals(q.getOrDefault("alpn","").trim()));
            Map<String,String> edits=new LinkedHashMap<>();
            List<String> omitted=new ArrayList<>();
            if(q.containsKey("extra")&&tcp&&inactiveExtra(q.get("extra"),q)){
                edits.put("extra","");
                omitted.add("extra");
            }
            // Legacy XHTTP XMUX lifetime is a client-side tuning parameter.
            // Preserve every other extension; never rewrite the transport.
            if(xray&&"xhttp".equals(net)){
                JSONObject extra=q.containsKey("extra")&&!q.get("extra").trim().isEmpty()
                    &&!"null".equals(q.get("extra").trim())?object(q.get("extra")):new JSONObject();
                JSONObject nested=extra.optJSONObject("xmux");
                JSONObject outer=q.containsKey("xmux")?object(q.get("xmux")):null;
                if(nested!=null&&outer!=null&&!nested.toString().equals(outer.toString()))return null;
                if(nested!=null&&omitLegacyLifetime(nested)){
                    extra.put("xmux",nested);
                    edits.put("extra",extra.toString());
                    omitted.add("extra.xmux.cMaxLifetimeMs");
                }
                if(outer!=null&&omitLegacyLifetime(outer)){
                    edits.put("xmux",outer.toString());
                    omitted.add("xmux.cMaxLifetimeMs");
                }
            }
            if(q.containsKey("fm")){
                String raw=q.get("fm").trim();
                JSONObject fm=raw.isEmpty()||"null".equals(raw)?new JSONObject():object(raw);
                if(fm.has("quicParams")){
                    Object value=fm.get("quicParams");
                    boolean empty=value==JSONObject.NULL||(value instanceof JSONObject&&((JSONObject)value).length()==0);
                    if(empty||nonQuic&&value instanceof JSONObject){
                        fm.remove("quicParams");omitted.add("fm.quicParams");
                    }
                }
                // Exported empty mask lists carry no mask settings.
                for(String category:new String[]{"tcp","udp"}){
                    JSONArray list=fm.optJSONArray(category);
                    if(list!=null&&list.length()==0){fm.remove(category);omitted.add("fm."+category);}
                }
                if(xray){
                    if(omitted.stream().anyMatch(name->name.startsWith("fm."))||fm.length()==0){
                        edits.put("fm",fm.length()==0?"":fm.toString());
                        if(fm.length()==0)omitted.add("fm");
                    }
                }else if(fm.length()==0||tcp&&onlyClientTcpFragment(fm,net,q,p.protocol)){
                    edits.put("fm","");omitted.add("fm");
                }else{
                    // sing-box cannot consume a remaining FinalMask object;
                    // never discard an unknown or server-dependent mask.
                    omitted.removeIf(name->name.startsWith("fm."));
                }
            }
            if(edits.isEmpty())return null;
            return new Retry(DpiOptions.edit(p,edits),omitted);
        }catch(Exception malformed){return null;}
    }

    private static boolean omitLegacyLifetime(JSONObject mux)throws JSONException{
        if(!mux.has("cMaxLifetimeMs"))return false;
        Object value=mux.get("cMaxLifetimeMs");
        if(value!=JSONObject.NULL&&(!(value instanceof Number||value instanceof String)
            ||!value.toString().matches("[0-9]{1,10}(-[0-9]{1,10})?")))return false;
        mux.remove("cMaxLifetimeMs");
        return true;
    }

    private static JSONObject object(String raw)throws JSONException{
        if(raw.length()>16384)throw new JSONException("option too large");
        return new JSONObject(raw);
    }
    private static boolean inactiveExtra(String raw,Map<String,String> q)throws JSONException{
        raw=raw.trim();
        if(raw.isEmpty()||"null".equals(raw))return true;
        JSONObject extra=object(raw);
        for(Iterator<String> it=extra.keys();it.hasNext();){
            String k=it.next();Object v=extra.get(k);
            if(JSONObject.NULL.equals(v))continue;
            if(Arrays.asList("host","path","mode").contains(k)){
                if(!(v instanceof String)||(!v.toString().isEmpty()&&!v.equals(q.get(k))))return false;
            }else if("xmux".equals(k)){
                if(!(v instanceof JSONObject))return false;
                JSONObject mux=(JSONObject)v;
                for(Iterator<String> keys=mux.keys();keys.hasNext();){
                    String name=keys.next();Object value=mux.get(name);
                    if(!Arrays.asList("maxConnections","maxConcurrency","cMaxReuseTimes","cMaxLifetimeMs","hMaxRequestTimes","hMaxReusableSecs","hKeepAlivePeriod").contains(name)
                        ||!(value instanceof Number||value instanceof String||value==JSONObject.NULL))return false;
                }
            }else if(!Arrays.asList("xPaddingBytes","scMaxEachPostBytes","scMinPostsIntervalMs","scStreamUpServerSecs","scMaxBufferedPosts","serverMaxHeaderBytes","noGRPCHeader","noSSEHeader","xPaddingObfsMode","xPaddingKey","xPaddingHeader","xPaddingPlacement","xPaddingMethod","sessionIDLength","uplinkChunkSize").contains(k)
                ||!(v instanceof String||v instanceof Number||v instanceof Boolean))return false;
        }
        return true;
    }
    private static boolean onlyClientTcpFragment(JSONObject fm,String net,Map<String,String> q,String protocol)throws Exception{
        if(fm.length()!=1||!fm.has("tcp"))return false;
        JSONArray masks=fm.optJSONArray("tcp");
        if(masks==null||masks.length()!=1||!"fragment".equals(masks.getJSONObject(0).optString("type")))return false;
        String security=q.getOrDefault("security","trojan".equals(protocol)?"tls":"none").toLowerCase(Locale.ROOT);
        JSONObject stream=new JSONObject().put("network",net).put("security",security);
        // Validate the same shape and types as the normal Xray compiler.
        DpiOptions.applyXray(stream,Collections.singletonMap("fm",fm.toString()));
        return true;
    }
}
