package pro.igla.vpn;

import java.util.*;
import org.json.*;

/** Optional, server-compatible transport values. The original subscription URL
 * is never rewritten; explicit false/zero count as present. */
final class TransportFields {
    static final String[] TCP={"socketTcpFastOpen","socketTcpMptcp","socketKeepAliveIdle","socketKeepAliveInterval"};
    static final String[] TLS={"ech","tlsFragment","tlsRecordFragment","tlsFragmentFallbackDelay"};
    static final String[] FRAGMENT={"fragmentPackets","fragmentLength","fragmentInterval","fragmentMaxSplit"};
    static final String[] NOISE={"noiseLength","noiseDelay"};
    static final String[] CDN={"cdnHttp","cdnMode","host","sni"};
    static final Set<String> KEYS=new LinkedHashSet<>();
    static {for(String[] keys:new String[][]{TCP,TLS,FRAGMENT,NOISE,CDN}) Collections.addAll(KEYS,keys);}
    final Map<String,String> values=new LinkedHashMap<>();
    final Set<String> override=new LinkedHashSet<>();
    String echStaticDraft="",fragmentPacketsDraft="";
    // Subscription-only CDN destination; Host and SNI are shared with the transport fields.
    String cdnEndpoint=null;
    int cdnTimeout=90;
    static TransportFields read(String raw){
        TransportFields fields=new TransportFields();
        try{
            JSONObject root=new JSONObject(raw),v=root.optJSONObject("values");JSONArray o=root.optJSONArray("override");
            fields.echStaticDraft=root.optString("echStaticDraft","");
            fields.fragmentPacketsDraft=root.optString("fragmentPacketsDraft","");
            if(root.has("cdnEndpoint"))fields.cdnEndpoint=root.optString("cdnEndpoint","");
            fields.cdnTimeout=root.optInt("cdnTimeout",90);
            if(v!=null)for(String key:KEYS)if(v.has(key)&&!v.isNull(key))fields.values.put(key,v.getString(key));
            if(o!=null)for(int i=0;i<o.length();i++)if(KEYS.contains(o.getString(i)))fields.override.add(o.getString(i));
            return fields;
        }catch(JSONException e){throw new IllegalArgumentException("Повреждены параметры транспорта",e);}
    }
    String serialize(){
        try{JSONObject root=new JSONObject().put("values",new JSONObject(values)).put("override",new JSONArray(override)).put("echStaticDraft",echStaticDraft).put("fragmentPacketsDraft",fragmentPacketsDraft);
            if(cdnEndpoint!=null)root.put("cdnEndpoint",cdnEndpoint).put("cdnTimeout",cdnTimeout);
            return root.toString();}
        catch(JSONException e){throw new IllegalStateException(e);}
    }
    SubscriptionFronting fronting(){
        return cdnEndpoint==null||cdnEndpoint.isEmpty()?null:new SubscriptionFronting(cdnEndpoint,values.getOrDefault("sni",""),values.getOrDefault("host",""),cdnTimeout);
    }
    void validate(){
        if("fronting".equals(values.get("cdnMode")))fronting();
        for(Map.Entry<String,String> e:values.entrySet()){
            String k=e.getKey(),v=e.getValue();
            if(v.isEmpty())continue;
            try{
                if(bool(k)&&!Arrays.asList("true","false","1","0").contains(v.toLowerCase(Locale.ROOT)))throw new IllegalArgumentException();
                switch(k){
                    case "fragmentPackets":DpiOptions.packets(v);break;
                    case "fragmentLength":DpiOptions.range(v,1,16384,k);break;
                    case "fragmentInterval":case "noiseDelay":DpiOptions.range(v,0,1000,k);break;
                    case "noiseLength":DpiOptions.range(v,1,1400,k);break;
                    case "fragmentMaxSplit":DpiOptions.range(v,1,64,k);break;
                    case "socketKeepAliveIdle":case "socketKeepAliveInterval":if(!v.matches("[0-9]{1,6}"))throw new IllegalArgumentException();break;
                    case "ech":if(!"off".equals(v)&&!EchOptions.automatic(v))DpiOptions.ech(v);break;
                    case "cdnHttp":if(!Arrays.asList("h2","h3").contains(v))throw new IllegalArgumentException();break;
                    case "cdnMode":if(!"fronting".equals(v))throw new IllegalArgumentException();break;
                    default:break;
                }
            }catch(Exception invalid){throw new IllegalArgumentException("Некорректный параметр: "+k);}
        }
    }
    static boolean bool(String key){return Arrays.asList("socketTcpFastOpen","socketTcpMptcp","tlsFragment","tlsRecordFragment").contains(key);}
    static Map<String,String> imported(Profile p){
        Map<String,String> source=DpiOptions.serverValues(p),result=new TreeMap<>();
        for(String key:DpiOptions.SERVER_FIELDS)if(source.containsKey(key)&&!source.get(key).trim().isEmpty())result.put(key,source.get(key));
        JSONObject fm=object(source.get("fm")),fragment=mask(fm,"tcp","fragment"),noise=mask(fm,"udp","noise");
        if(fragment!=null)for(String key:FRAGMENT){
            String fk=fragmentKey(key);
            if(fragment.has(fk))result.putIfAbsent(key,"fragmentPackets".equals(key)&&fragment.optString(fk).isEmpty()?"all":fragment.optString(fk));
            else if("fragmentInterval".equals(key)&&fragment.has("interval"))result.putIfAbsent(key,fragment.optString("interval"));
        }
        JSONArray entries=noise==null?null:noise.optJSONArray("noise");
        if(entries!=null&&entries.length()==1){
            JSONObject entry=entries.optJSONObject(0);
            if(entry!=null){if(entry.has("rand"))result.putIfAbsent("noiseLength",entry.optString("rand"));if(entry.has("delay"))result.putIfAbsent("noiseDelay",entry.optString("delay"));}
        }
        // Ordinary Host and SNI belong to the server, not an imported add-on.
        if(source.containsKey("cdnHttp")||source.containsKey("cdnMode"))
            for(String key:CDN)if(source.containsKey(key)&&!source.get(key).trim().isEmpty())result.put(key,source.get(key));
        return result;
    }
    static String serverKey(Profile p){
        // Keep a user's selection if a subscription changes just the add-on fields.
        Map<String,String> remove=new HashMap<>();
        for(String k:DpiOptions.SERVER_FIELDS)remove.put(k,"");
        remove.put("cdnHttp","");remove.put("cdnMode","");remove.put("fm","");
        try{return ProfileList.identity(DpiOptions.edit(p,remove));}
        catch(RuntimeException e){return ProfileList.identity(p);}
    }
    private static JSONObject object(String raw){
        try{return raw==null?null:new JSONObject(raw);}catch(JSONException invalid){return null;}
    }
    private static JSONObject mask(JSONObject fm,String cat,String type){
        JSONArray masks=fm==null?null:fm.optJSONArray(cat);
        if(masks!=null)for(int i=0;i<masks.length();i++){
            JSONObject m=masks.optJSONObject(i);if(m!=null&&type.equals(m.optString("type")))return m.optJSONObject("settings");
        }
        return null;
    }
    private static String fragmentKey(String key){
        switch(key){case "fragmentPackets":return "packets";case "fragmentLength":return "length";case "fragmentInterval":return "delay";case "fragmentMaxSplit":return "maxSplit";default:return null;}
    }
    void seedLegacy(ConnectionSettings legacy,String[] group){
        if(group==TCP){
            if(legacy.tfo)values.putIfAbsent("socketTcpFastOpen","true");
            if(legacy.keepAlive){values.putIfAbsent("socketKeepAliveIdle",String.valueOf(legacy.keepIdle));values.putIfAbsent("socketKeepAliveInterval",String.valueOf(legacy.keepInterval));}
        }else if(group==FRAGMENT&&legacy.fragment){
            values.putIfAbsent("fragmentPackets",legacy.fragmentPackets);values.putIfAbsent("fragmentLength",legacy.fragmentLength);values.putIfAbsent("fragmentInterval",legacy.fragmentInterval);
        }else if(group==NOISE&&legacy.noise){
            values.putIfAbsent("noiseLength",legacy.noiseLength);values.putIfAbsent("noiseDelay",legacy.noiseDelay);
        }else if(group==TLS){
            if(legacy.echMode==EchOptions.Mode.AUTO)values.putIfAbsent("ech","auto");
            if(legacy.echMode==EchOptions.Mode.OFF)values.putIfAbsent("ech","off");
        }
    }
    ConnectionSettings afterGroup(ConnectionSettings legacy,String[] group,boolean compatFragment,String doh){
        return new ConnectionSettings(legacy.mtu,legacy.probeSeconds,legacy.sniff,group!=TCP&&legacy.keepAlive,
            legacy.keepIdle,legacy.keepInterval,group!=TCP&&legacy.tfo,legacy.mux,
            group==FRAGMENT?compatFragment:legacy.fragment,group!=NOISE&&legacy.noise,legacy.ipMode,legacy.allowUdp,legacy.visionUdp443,
            group==FRAGMENT?values.getOrDefault("fragmentPackets",DpiOptions.PACKETS):legacy.fragmentPackets,
            group==FRAGMENT?values.getOrDefault("fragmentLength",DpiOptions.LENGTH):legacy.fragmentLength,
            group==FRAGMENT?values.getOrDefault("fragmentInterval",DpiOptions.INTERVAL):legacy.fragmentInterval,legacy.noiseLength,legacy.noiseDelay,
            group==TLS?EchOptions.Mode.PROFILE:legacy.echMode,doh);
    }
    ConnectionSettings connectionFor(Profile p,ConnectionSettings base){
        if(p.isAwg())return base;
        Map<String,String> source=DpiOptions.serverValues(p);
        String ech=values.get("ech");
        boolean applies=ech!=null&&!ech.isEmpty()&&(override.contains("ech")||!source.containsKey("ech"));
        if(!applies&&!source.containsKey("ech"))return base;
        String effective=applies?ech:source.get("ech");
        EchOptions.Mode mode=EchOptions.automatic(effective)?EchOptions.Mode.AUTO:"off".equals(effective)?EchOptions.Mode.OFF:EchOptions.Mode.PROFILE;
        return new ConnectionSettings(base.mtu,base.probeSeconds,base.sniff,base.keepAlive,base.keepIdle,base.keepInterval,
            base.tfo,base.mux,base.fragment,base.noise,base.ipMode,base.allowUdp,base.visionUdp443,base.fragmentPackets,base.fragmentLength,
            base.fragmentInterval,base.noiseLength,base.noiseDelay,mode,base.echDoh);
    }
    Profile merge(Profile p){
        if(values.isEmpty()||p.isAwg())return p;
        Map<String,String> original=DpiOptions.serverValues(p),changes=new LinkedHashMap<>();
        JSONObject fm=object(original.get("fm")),extra=object(original.get("extra"));
        JSONObject fragment=mask(fm,"tcp","fragment"),noise=mask(fm,"udp","noise");
        boolean fmChanged=false,extraChanged=false;
        try{
            for(String key:KEYS){
                String value=values.get(key);
                if(value==null||value.trim().isEmpty())continue;
                boolean force=override.contains(key);

                String fk=fragmentKey(key);
                if(fk!=null&&fragment!=null){
                    boolean present=fragment.has(fk)||"delay".equals(fk)&&fragment.has("interval");
                    if(force||!present){
                        if("delay".equals(fk))fragment.remove("interval");
                        fragment.put(fk,"packets".equals(fk)&&"all".equals(value)?"":value);fmChanged=true;
                    }
                    continue;
                }
                if(key.startsWith("noise")&&noise!=null){
                    // A structured noise mask can contain several entries. Change
                    // each existing entry only when explicitly requested.
                    JSONArray list=noise.optJSONArray("noise");
                    if(list!=null)for(int j=0;j<list.length();j++){
                        JSONObject entry=list.optJSONObject(j);String nk="noiseLength".equals(key)?"rand":"delay";
                        if(entry!=null&&(force||!entry.has(nk))){entry.put(nk,value);fmChanged=true;}
                    }
                    continue;
                }
                boolean present=original.containsKey(key)||"sni".equals(key)&&original.containsKey("serverName");
                if(!force&&present)continue;
                if("host".equals(key)&&extra!=null&&extra.has("host")){
                    if(force){extra.put("host",value);extraChanged=true;}continue;
                }
                if("cdnHttp".equals(key)&&original.containsKey("alpn")&&!force)continue;
                // OFF is an explicit setting; unmodified links retain their ECH.
                if("ech".equals(key)&&"off".equals(value)){if(force&&present)changes.put(key,"");continue;}
                if("sni".equals(key)&&original.containsKey("serverName"))changes.put("serverName","");
                changes.put(key,value);
            }
            if(fmChanged)changes.put("fm",fm.toString());
            if(extraChanged)changes.put("extra",extra.toString());
        }catch(JSONException invalid){throw new IllegalArgumentException("Некорректная маска транспорта",invalid);}
        return changes.isEmpty()?p:DpiOptions.edit(p,changes);
    }
}
