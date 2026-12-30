package pro.igla.vpn;

import java.util.ArrayList;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import org.json.*;
import java.util.List;
import java.util.Locale;

final class ProfileList {
    private ProfileList() {}
    /** A stable immutable snapshot: raw URI and safe metadata are read once;
     * individual profiles are parsed only when actually needed. A scan can retain
     * this list even while rows are removed from the live database. */
    static final class StoredProfile {
        final String raw,id,name,endpoint,connection;
        private volatile Profile parsed;
        StoredProfile(String raw,String id,String name,String endpoint,String connection){
            this.raw=raw;this.id=id;this.name=name;this.endpoint=endpoint;this.connection=connection;
        }
        synchronized Profile profile(){
            if(parsed==null){
                Profile p=Profile.parse(raw);p.identityCache=id;p.nameCache=name;p.endpointCache=endpoint;p.connectionCache=connection;parsed=p;
            }
            return parsed;
        }
    }
    static final class StoredSnapshot extends AbstractList<Profile> implements RandomAccess{
        final List<StoredProfile> rows;
        StoredSnapshot(List<StoredProfile> rows){this.rows=Collections.unmodifiableList(new ArrayList<>(rows));}
        @Override public int size(){return rows.size();}
        @Override public Profile get(int index){return rows.get(index).profile();}
    }
    static String identityAt(List<Profile> profiles,int index){
        return profiles instanceof StoredSnapshot?((StoredSnapshot)profiles).rows.get(index).id:identity(profiles.get(index));
    }
    static String connectionAt(List<Profile> profiles,int index){
        return profiles instanceof StoredSnapshot?((StoredSnapshot)profiles).rows.get(index).connection:connectionLabel(profiles.get(index));
    }
    static List<String> endpoints(List<Profile> profiles){
        List<String> result=new ArrayList<>(profiles.size());
        if(profiles instanceof StoredSnapshot){for(StoredProfile row:((StoredSnapshot)profiles).rows)result.add(row.endpoint);}
        else for(Profile p:profiles)result.add(endpointGroup(p));
        return result;
    }
    static int indexOfIdentity(List<Profile> profiles,String id){
        for(int i=0;i<profiles.size();i++)if(id.equals(identityAt(profiles,i)))return i;
        return -1;
    }
    static List<Profile> append(List<Profile> current,List<Profile> imported) {
        // Existing indices and order remain stable, including the active VPN.
        List<Profile> result=new ArrayList<>(current);
        java.util.Set<String> known=new java.util.HashSet<>();
        for(Profile p:current) known.add(identity(p));
        for(Profile p:imported) if(known.add(identity(p))) result.add(p);
        return result;
    }
    // Presentation grouping must never mutate the profile list: its indices
    // identify the active VPN, selected server and scan/speed measurements.
    static final class NameGroup {
        final String key;
        final String name;
        final List<Integer> indices=new ArrayList<>();
        NameGroup(String key,String name) { this.key=key; this.name=name; }
    }
    static String groupKey(String name) {
        return java.text.Normalizer.normalize(name,java.text.Normalizer.Form.NFC)
                .replaceAll("[\\s\\p{Z}]+"," ").trim().toLowerCase(Locale.ROOT);
    }
    static List<NameGroup> groupByName(List<String> names,List<Integer> visibleIndices) {
        Map<String,NameGroup> groups=new LinkedHashMap<>();
        for(int index:visibleIndices) {
            String name=names.get(index);
            String key=groupKey(name);
            NameGroup group=groups.get(key);
            if(group==null) {
                group=new NameGroup(key,name);
                groups.put(key,group);
            }
            group.indices.add(index);
        }
        return new ArrayList<>(groups.values());
    }
    static String displayName(Profile profile) {
        String cached=profile.nameCache;if(cached!=null)return cached;
        if(NodeType.of(profile)==NodeType.RELAY||NodeType.of(profile)==NodeType.DNS){
            URI u=URI.create(profile.raw);String name=u.getFragment();
            return profile.nameCache=name!=null&&!name.isEmpty()?name:NodeType.of(profile)==NodeType.RELAY?RelayNode.endpoint(profile):u.getHost()==null?"DNS stamp":u.getHost();
        }
        String full=XrayConfig.label(profile);
        int separator=full.indexOf("  ·  ");
        return profile.nameCache=separator<0?full:full.substring(separator+5);
    }
    static String endpointGroup(Profile profile){
        String cached=profile.endpointCache;if(cached!=null)return cached;
        return profile.endpointCache=computeEndpointGroup(profile);
    }
    static String connectionLabel(Profile profile){String cached=profile.connectionCache;return cached!=null?cached:(profile.connectionCache=NodeType.of(profile)==NodeType.RELAY?RelayNode.label(profile):NodeType.of(profile)==NodeType.DNS?profile.protocol.toUpperCase(Locale.ROOT):XrayConfig.connectionLabel(profile));}
    private static String computeEndpointGroup(Profile profile){
        try{
            if(NodeType.of(profile)==NodeType.RELAY)return RelayNode.endpoint(profile);
            URI uri=URI.create(profile.raw);
            String host=profile.isAwg()?profile.awg().host:uri.getHost();
            if("ss".equals(profile.protocol)&&host==null){
                String body=profile.raw.substring(5).split("[?#]",2)[0];
                String decoded=new String(Subscription.decodeBase64(body),StandardCharsets.UTF_8);
                int at=decoded.lastIndexOf('@');
                if(at>=0)host=URI.create("tcp://"+decoded.substring(at+1)).getHost();
            }
            if("vmess".equals(profile.protocol)&&uri.getPort()<0){
                String body=uri.getSchemeSpecificPart().substring(2).split("[?]",2)[0];
                JSONObject json=new JSONObject(new String(Base64.getDecoder().decode(body.replace('-','+').replace('_','/')),StandardCharsets.UTF_8));
                host=json.optString("add");
            }
            if(host!=null&&!host.isEmpty()){
                host=host.toLowerCase(Locale.ROOT).replaceAll("^\\[|\\]$","");
                if(host.contains(":")&&host.matches("[0-9a-f:.]+")) host=java.net.InetAddress.getByName(host).getHostAddress();
                if(host.endsWith("."))host=host.substring(0,host.length()-1);
                return host;
            }
        }catch(Exception ignored){}
        return displayName(profile);
    }
    static List<String> names(List<Profile> profiles) {
        List<String> names=new ArrayList<>(profiles.size());
        if(profiles instanceof StoredSnapshot){for(StoredProfile row:((StoredSnapshot)profiles).rows)names.add(row.name);}
        else for(Profile p:profiles) names.add(displayName(p));
        return names;
    }
    // Keep the relative order of surviving groups, even when their first
    // profile was removed. New groups are appended in import order.
    static List<String> reconcileGroupOrder(List<String> previous,List<String> names) {
        Set<String> remaining=new LinkedHashSet<>();
        for(String name:names) remaining.add(groupKey(name));
        List<String> order=new ArrayList<>();
        for(String key:previous) if(remaining.remove(key)) order.add(key);
        order.addAll(remaining);
        return order;
    }
    static List<NameGroup> orderedGroups(List<String> names,List<Integer> visible,List<String> order) {
        Map<String,Integer> rank=new HashMap<>();
        for(int i=0;i<order.size();i++) rank.put(order.get(i),i);
        List<NameGroup> groups=groupByName(names,visible);
        groups.sort(Comparator.comparingInt(g->rank.getOrDefault(g.key,Integer.MAX_VALUE)));
        return groups;
    }
    static final class ScanItem {
        final int sourceIndex, groupPosition, groupSize, totalPosition, totalSize;
        final String groupName;
        ScanItem(int sourceIndex,String groupName,int groupPosition,int groupSize,int totalPosition,int totalSize) {
            this.sourceIndex=sourceIndex; this.groupName=groupName;
            this.groupPosition=groupPosition; this.groupSize=groupSize;
            this.totalPosition=totalPosition; this.totalSize=totalSize;
        }
        String progress() {
            return groupName+" · "+groupPosition+"/"+groupSize+" · всего "+totalPosition+"/"+totalSize;
        }
    }
    // Scope is a snapshot of eligible identities; visual group collapse is irrelevant.
    static List<ScanItem> scanPlan(List<Profile> original,List<String> order) {
        return scanPlan(original,order,null);
    }
    static List<ScanItem> scanPlan(List<Profile> original,List<String> order,Set<String> scope) {
        List<Integer> all=new ArrayList<>(original.size());
        for(int i=0;i<original.size();i++) if(NodeType.vpn(original.get(i))&&(scope==null||scope.contains(identityAt(original,i)))) all.add(i);
        List<ScanItem> plan=new ArrayList<>(original.size());
        for(NameGroup group:orderedGroups(names(original),all,order)) {
            for(int i=0;i<group.indices.size();i++)
                plan.add(new ScanItem(group.indices.get(i),group.name,i+1,group.indices.size(),plan.size()+1,all.size()));
        }
        return Collections.unmodifiableList(plan);
    }
    // Ignore display-only names, but preserve credentials and transport settings.
    // Hash the normalized identity; never store a second copy of credentials.
    static String identity(Profile profile) {
        String cached=profile.identityCache;if(cached!=null)return cached;
        return profile.identityCache=computeIdentity(profile);
    }
    private static String computeIdentity(Profile profile) {
        String raw=profile.raw.split("#",2)[0];
        String normalized=raw;
        try {
            URI uri=URI.create(raw);
            String scheme=profile.protocol.equals("hy2")?"hysteria2":profile.protocol;
            if("vmess".equals(scheme)) {
                String body=uri.getSchemeSpecificPart().substring(2).split("\\?",2)[0];
                JSONObject json=new JSONObject(new String(Base64.getDecoder().decode(body.replace('-','+').replace('_','/')),StandardCharsets.UTF_8));
                json.remove("ps");
                normalized="vmess:"+canonical(json);
                if(uri.getRawQuery()!=null) normalized+="?"+uri.getRawQuery();
            } else if(!profile.isAwg()&&!"sdns".equals(scheme)&&uri.getHost()!=null) {
                String host=uri.getHost().toLowerCase(Locale.ROOT);
                List<String> query=new ArrayList<>();
                if(uri.getRawQuery()!=null) {
                    query.addAll(Arrays.asList(uri.getRawQuery().split("&",-1)));
                    // Stable sort by key, preserving order of repeated parameters.
                    query.sort(Comparator.comparing(q->q.split("=",2)[0]));
                }
                normalized=scheme+"://"+(uri.getRawUserInfo()==null?"":uri.getRawUserInfo()+"@")
                        +host+":"+uri.getPort()+(uri.getRawPath()==null?"":uri.getRawPath())
                        +(uri.getRawQuery()==null?"":"?"+String.join("&",query));
            } else if(scheme.equals("hysteria2")) normalized=scheme+raw.substring(raw.indexOf(':'));
        } catch(Exception ignored) { /* Conservative exact identity minus label. */ }
        try {
            byte[] hash=MessageDigest.getInstance("SHA-256").digest(normalized.getBytes(StandardCharsets.UTF_8));
            StringBuilder key=new StringBuilder(64);
            for(byte b:hash) key.append(String.format(Locale.ROOT,"%02x",b&255));
            return key.toString();
        } catch(java.security.NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
    }
    private static String canonical(Object value) throws JSONException {
        if(value instanceof JSONObject) {
            JSONObject obj=(JSONObject)value;
            List<String> keys=new ArrayList<>();
            obj.keys().forEachRemaining(keys::add); Collections.sort(keys);
            StringBuilder out=new StringBuilder("{");
            for(String key:keys) out.append(JSONObject.quote(key)).append(':').append(canonical(obj.get(key))).append(',');
            return out.append('}').toString();
        }
        if(value instanceof JSONArray) {
            JSONArray arr=(JSONArray)value;
            StringBuilder out=new StringBuilder("[");
            for(int i=0;i<arr.length();i++) out.append(canonical(arr.get(i))).append(',');
            return out.append(']').toString();
        }
        return value instanceof String?JSONObject.quote((String)value):String.valueOf(value);
    }
    static List<Profile> verified(List<Profile> current,Set<String> checked) {
        List<Profile> result=new ArrayList<>();
        for(int i=0;i<current.size();i++)if(checked.contains(identityAt(current,i)))result.add(current.get(i));
        return result;
    }
    static boolean matchesProtocol(Profile profile,String protocol) {
        if(protocol==null || protocol.isEmpty()) return true;
        String actual=profile.protocol.toLowerCase(Locale.ROOT);
        String wanted=protocol.toLowerCase(Locale.ROOT);
        if("igla-relay".equals(actual)){try{String mode=RelayNode.decode(profile.raw).mode;return wanted.equals(mode)||("turn".equals(wanted)&&RelaySettings.TURN.equals(mode));}catch(RuntimeException invalid){return false;}}
        if("socks".equals(wanted))return "socks".equals(actual)||"socks5".equals(actual);
        if("hysteria2".equals(wanted)) return "hysteria2".equals(actual)||"hy2".equals(actual);
        return wanted.equals(actual);
    }
    static int afterDelete(int oldIndex,int removed,int remaining) {
        if(remaining==0) return 0;
        if(oldIndex>removed) return oldIndex-1;
        return Math.max(0,Math.min(oldIndex,remaining-1));
    }
}
