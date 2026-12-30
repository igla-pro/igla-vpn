package pro.igla.vpn;
import org.junit.Test;
import java.util.Arrays;
import java.util.List;
import static org.junit.Assert.*;

public class ProfileListTest {
    @Test public void appendKeepsOrderAndExistingIndices() {
        List<Profile> existing=Subscription.decode("socks://192.0.2.1:1080#one\nss://aes-256-gcm:test@192.0.2.2:8388#two");
        List<Profile> added=Subscription.decode("socks://192.0.2.1:1080#one\ntrojan://test@192.0.2.3:443#three\ntrojan://test@192.0.2.3:443#three");
        List<Profile> result=ProfileList.append(existing,added);
        assertEquals(3,result.size());
        assertSame(existing.get(0),result.get(0));
        assertSame(existing.get(1),result.get(1));
        assertEquals("trojan",result.get(2).protocol);
        assertEquals(2,existing.size());
        assertEquals(3,Subscription.decode(ScanPolicy.serialize(result)).size());
    }
    @Test public void ignoresNamesAndQueryOrderButKeepsCredentialsAndTransport() {
        List<Profile> result=ProfileList.append(Subscription.decode("vless://id@EXAMPLE.org:443?type=ws&path=%2F#old"),
                Subscription.decode("vless://id@example.org:443?path=%2F&type=ws#new\nvless://different@example.org:443?type=ws&path=%2F#other\nvless://id@example.org:443?type=tcp&path=%2F#tcp"));
        assertEquals(3,result.size());
        assertEquals("vless://id@EXAMPLE.org:443?type=ws&path=%2F#old",result.get(0).raw);
        assertEquals(ProfileList.identity(Profile.parse("hy2://pw@192.0.2.1:443#name")),
                ProfileList.identity(Profile.parse("hysteria2://pw@192.0.2.1:443#another")));
        assertNotEquals(ProfileList.identity(Profile.parse("ss://aes-256-gcm:pw@192.0.2.1:443#one")),
                ProfileList.identity(Profile.parse("ss://aes-256-gcm:other@192.0.2.1:443#one")));
    }
    @Test public void vmessIgnoresDisplayNameAndJsonOrder() {
        String a="{\"v\":\"2\",\"ps\":\"A\",\"add\":\"host\",\"port\":\"443\",\"id\":\"id\"}";
        String b="{\"id\":\"id\",\"port\":\"443\",\"add\":\"host\",\"ps\":\"B\",\"v\":\"2\"}";
        String x="vmess://"+java.util.Base64.getEncoder().encodeToString(a.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        String y="vmess://"+java.util.Base64.getEncoder().encodeToString(b.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(ProfileList.identity(Profile.parse(x)),ProfileList.identity(Profile.parse(y)));
    }
    @Test public void verifiedExportsOnlyConfirmedProfiles() {
        List<Profile> items=Subscription.decode("socks://192.0.2.1:1080#one\nsocks://192.0.2.2:1080#two");
        java.util.Set<String> ids=java.util.Collections.singleton(ProfileList.identity(items.get(1)));
        assertEquals(java.util.Collections.singletonList(items.get(1)),ProfileList.verified(items,ids));
        assertTrue(ProfileList.verified(items,java.util.Collections.emptySet()).isEmpty());
    }
    @Test public void engineChoiceIsStrictExceptBoth() {
        assertTrue(EngineManager.permits(EngineManager.AUTO,EngineManager.XRAY));
        assertTrue(EngineManager.permits(EngineManager.AUTO,EngineManager.SING));
        assertFalse(EngineManager.permits(EngineManager.XRAY,EngineManager.SING));
        assertFalse(EngineManager.permits(EngineManager.SING,EngineManager.XRAY));
    }
    @Test public void exactProtocolFilteringIncludesHysteriaAlias() {
        Profile p=Profile.parse("hy2://test@192.0.2.1:443");
        assertTrue(ProfileList.matchesProtocol(p,"hysteria2"));
        assertTrue(ProfileList.matchesProtocol(p,""));
        assertFalse(ProfileList.matchesProtocol(p,"ss"));
        assertTrue(ProfileList.matchesProtocol(Profile.parse("socks://192.0.2.1:1080"),"SOCKS"));
    }
    @Test public void groupsNamesAcrossImportsWithoutReindexingProfiles() {
        List<Profile> existing=Subscription.decode("socks://192.0.2.1:1080#Germany\nsocks://192.0.2.2:1080#Japan");
        List<Profile> merged=ProfileList.append(existing,Subscription.decode(
                "trojan://test@192.0.2.3:443# germany \nsocks://192.0.2.4:1080#Japan\nsocks://192.0.2.5:1080#France"));
        assertEquals(5,merged.size());
        assertSame(existing.get(0),merged.get(0));
        assertSame(existing.get(1),merged.get(1));
        List<String> names=new java.util.ArrayList<>();
        for(Profile profile:merged) {
            String full=XrayConfig.label(profile);
            names.add(full.substring(full.indexOf("  ·  ")+5));
        }
        List<ProfileList.NameGroup> groups=ProfileList.groupByName(names,Arrays.asList(0,1,2,3,4));
        assertEquals(3,groups.size());
        assertEquals("Germany",groups.get(0).name);
        assertEquals(Arrays.asList(0,2),groups.get(0).indices);
        assertEquals(Arrays.asList(1,3),groups.get(1).indices);
        assertEquals(Arrays.asList(4),groups.get(2).indices);
        assertEquals(5,Subscription.decode(ScanPolicy.serialize(merged)).size());
        List<ProfileList.NameGroup> filtered=ProfileList.groupByName(names,Arrays.asList(1,3));
        assertEquals(1,filtered.size());
        assertEquals(Arrays.asList(1,3),filtered.get(0).indices);
        assertNotEquals(ProfileList.identity(merged.get(0)),ProfileList.identity(merged.get(2)));
    }
    @Test public void groupingPreservesUnicodeNamesAndDoesNotInferCountries() {
        List<ProfileList.NameGroup> groups=ProfileList.groupByName(
                Arrays.asList("🇩🇪 Berlin  1","🇩🇪 berlin 1","🇩🇪 Berlin 2","Japan"),Arrays.asList(0,1,2,3));
        assertEquals(3,groups.size());
        assertEquals(Arrays.asList(0,1),groups.get(0).indices);
        assertEquals(Arrays.asList(2),groups.get(1).indices);
    }
    @Test public void groupedScanPlanMatchesDisplayAndPreservesSnapshot() {
        List<Profile> original=Subscription.decode("trojan://test@192.0.2.1:1080#Germany\ntrojan://test@192.0.2.2:1080#Japan\ntrojan://test@192.0.2.3:1080#germany\ntrojan://test@192.0.2.4:1080#USA\ntrojan://test@192.0.2.5:1080#Japan");
        List<String> order=ProfileList.reconcileGroupOrder(java.util.Collections.emptyList(),ProfileList.names(original));
        List<ProfileList.ScanItem> plan=ProfileList.scanPlan(original,order);
        List<Integer> visited=new java.util.ArrayList<>();
        for(ProfileList.ScanItem item:plan) visited.add(item.sourceIndex);
        assertEquals(Arrays.asList(0,2,1,4,3),visited);
        assertEquals("Germany · 2/2 · всего 2/5",plan.get(1).progress());
        assertEquals("Japan · 1/2 · всего 3/5",plan.get(2).progress());
        List<Profile> remaining=new java.util.ArrayList<>(original);
        remaining.remove(0);
        List<String> stable=ProfileList.reconcileGroupOrder(order,ProfileList.names(remaining));
        assertEquals(order,stable);
        List<ProfileList.NameGroup> visible=ProfileList.orderedGroups(ProfileList.names(remaining),Arrays.asList(0,1,2,3),stable);
        assertEquals("germany",visible.get(0).key);
        assertEquals(Arrays.asList(1),visible.get(0).indices);
        assertEquals(5,original.size());
        assertEquals(5,plan.size());
        assertSame(original.get(2),remaining.get(1));
    }
    @Test public void scopedPlanNeverVisitsOtherSubscriptions(){
        List<Profile> all=Subscription.decode("trojan://test@192.0.2.1:1080#Group\ntrojan://test@192.0.2.2:1080#Other\ntrojan://test@192.0.2.3:1080#Group");
        java.util.Set<String> scope=new java.util.HashSet<>(Arrays.asList(ProfileList.identity(all.get(0)),ProfileList.identity(all.get(2))));
        List<ProfileList.ScanItem> plan=ProfileList.scanPlan(all,java.util.Collections.emptyList(),scope);
        assertEquals(2,plan.size());assertEquals(0,plan.get(0).sourceIndex);assertEquals(2,plan.get(1).sourceIndex);assertEquals(2,plan.get(1).totalSize);
        assertTrue(ProfileList.scanPlan(all,java.util.Collections.emptyList(),java.util.Collections.emptySet()).isEmpty());
    }
    @Test public void deletionRemapsSelection() {
        assertEquals(1,ProfileList.afterDelete(2,0,2));
        assertEquals(0,ProfileList.afterDelete(0,0,2));
        assertEquals(1,ProfileList.afterDelete(2,2,2));
        assertEquals(0,ProfileList.afterDelete(0,0,0));
    }
}
