package pro.igla.vpn;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;

/** Differential audit. A changed JSON is not a claim of native support.
 * An unchanged JSON can also mean a default, alias or dependent field. */
final class CapabilityRegistry {
    private CapabilityRegistry(){}
    static final int LIMIT=64;
    interface Compiler { String compile(Profile p) throws XrayConfig.InvalidProfile; }
    enum Status {
        CONFIG_CHANGED("Передаётся в JSON · ядро не проверено"),
        NO_CONFIG_EFFECT("JSON не меняется · default, alias или игнорирование"),
        BLOCKER("Блокирует генерацию"),
        DEPENDENCY("Обязательный или зависимый параметр"),
        BASE_REJECTED("Конфигурация отклонена · отдельно не определено"),
        ERROR("Не удалось проверить");
        final String label;
        Status(String label){this.label=label;}
    }
    static final class Audit {
        final Map<String,Status> fields=new LinkedHashMap<>();
        String error="";
        boolean truncated;
    }
    static Set<String> names(Profile p){
        Set<String> names=new TreeSet<>();
        String raw=p.raw.split("#",2)[0];
        int query=raw.indexOf('?');
        if("vmess".equals(p.protocol)){
            try{
                String encoded=raw.substring(8,query<0?raw.length():query);
                JSONObject vm=new JSONObject(new String(Base64.getDecoder().decode(encoded.replace('-','+').replace('_','/')),StandardCharsets.UTF_8));
                for(Iterator<String> it=vm.keys();it.hasNext();){
                    String key=it.next();
                    if(!Arrays.asList("v","ps","add","port","id").contains(key))names.add(key);
                }
            }catch(Exception ignored){}
        }
        if(query>=0)for(String part:raw.substring(query+1).split("&")){
            try{names.add(URLDecoder.decode(part.split("=",2)[0].replace("+","%2B"),"UTF-8"));}
            catch(Exception ignored){}
        }
        return names;
    }
    static String safeName(String key){return key.matches("[A-Za-z][A-Za-z0-9_.-]{0,63}")?key:"Неизвестное поле";}
    static Audit inspect(Profile p,Compiler compiler){
        Audit result=new Audit();
        if(p.isAwg()){result.error="Аудит URI не применяется к AmneziaWG";return result;}
        Set<String> names=names(p);
        JSONObject baseline=null;
        try{baseline=new JSONObject(compiler.compile(p));}
        catch(XrayConfig.InvalidProfile e){result.error=e.getMessage();}
        catch(Exception|LinkageError e){result.error="Ошибка формирования конфигурации";return result;}
        int index=0;
        for(String key:names){
            if(index++>=LIMIT){result.truncated=true;break;}
            Status status=compare(p,compiler,baseline,key,"");
            String name=safeName(key);
            if(result.fields.containsKey(name))name=name+" #"+index;
            result.fields.put(name,status);
        }
        // Inspect structured options separately, including FinalMask settings.
        Map<String,String> rawValues;
        try{rawValues=DpiOptions.serverValues(p);}catch(Exception invalid){return result;}
        int[] count={index>LIMIT?LIMIT:index};
        for(String key:new String[]{"fm","extra","xmux"}){
            String value=rawValues.get(key);
            if(value==null||value.length()>16384)continue;
            try{JSONObject root=new JSONObject(value);
                inspectObject(p,compiler,baseline,result,key,root,root,new ArrayList<>(),count);
            }catch(Exception ignored){/* malformed options already reported by the compiler */}
        }
        return result;
    }
    private static Status compare(Profile p,Compiler compiler,JSONObject baseline,String key,String replacement){
        try{
            Profile without=DpiOptions.edit(p,Collections.singletonMap(key,replacement));
            JSONObject candidate=new JSONObject(compiler.compile(without));
            return baseline==null?Status.BLOCKER:equivalent(baseline,candidate)?Status.NO_CONFIG_EFFECT:Status.CONFIG_CHANGED;
        }catch(XrayConfig.InvalidProfile e){return baseline==null?Status.BASE_REJECTED:Status.DEPENDENCY;}
        catch(Exception|LinkageError e){return Status.ERROR;}
    }
    private static void inspectObject(Profile p,Compiler compiler,JSONObject baseline,Audit result,String key,
                                      JSONObject root,Object node,List<Object> path,int[] count) throws JSONException {
        if(path.size()>8){result.truncated=true;return;}
        if(node instanceof JSONObject){
            JSONObject object=(JSONObject)node;
            for(Iterator<String> it=object.keys();it.hasNext();){
                if(count[0]>=LIMIT){result.truncated=true;return;}
                String member=it.next();List<Object> next=new ArrayList<>(path);next.add(member);
                Object child=object.get(member);
                if(child instanceof JSONObject||child instanceof JSONArray){
                    inspectObject(p,compiler,baseline,result,key,root,child,next,count);
                }else{
                    JSONObject copy=new JSONObject(root.toString());Object parent=copy;
                    for(Object part:path)parent=part instanceof Integer?((JSONArray)parent).get((Integer)part):((JSONObject)parent).get((String)part);
                    ((JSONObject)parent).remove(member);
                    StringBuilder label=new StringBuilder(key);
                    for(Object part:next)if(part instanceof Integer)label.append("[").append(part).append("]");else label.append(".").append(safeName((String)part));
                    result.fields.put(label.toString(),compare(p,compiler,baseline,key,copy.toString()));
                    count[0]++;
                }
            }
        }else if(node instanceof JSONArray){
            JSONArray array=(JSONArray)node;
            for(int i=0;i<array.length();i++){
                if(count[0]>=LIMIT){result.truncated=true;return;}
                List<Object> next=new ArrayList<>(path);next.add(i);
                Object item=array.get(i);
                if(item instanceof JSONObject||item instanceof JSONArray)inspectObject(p,compiler,baseline,result,key,root,item,next,count);
            }
        }
    }
    static boolean equivalent(Object a,Object b) throws JSONException {
        if(a==b)return true;
        if(a instanceof JSONObject&&b instanceof JSONObject){
            JSONObject x=(JSONObject)a,y=(JSONObject)b;
            if(x.length()!=y.length())return false;
            for(Iterator<String> it=x.keys();it.hasNext();){
                String k=it.next();if(!y.has(k)||!equivalent(x.get(k),y.get(k)))return false;
            }
            return true;
        }
        if(a instanceof JSONArray&&b instanceof JSONArray){
            JSONArray x=(JSONArray)a,y=(JSONArray)b;
            if(x.length()!=y.length())return false;
            for(int i=0;i<x.length();i++)if(!equivalent(x.get(i),y.get(i)))return false;
            return true;
        }
        return Objects.equals(a,b);
    }
    static void rejectPresent(Map<String,String> q,String... keys) throws XrayConfig.InvalidProfile {
        List<String> present=new ArrayList<>();
        for(String key:keys)if(q.containsKey(key))present.add(key);
        if(!present.isEmpty())throw new XrayConfig.InvalidProfile("Неподдерживаемые параметры: "+String.join(", ",present));
    }
}
