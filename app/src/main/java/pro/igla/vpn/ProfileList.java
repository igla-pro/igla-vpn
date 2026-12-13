package pro.igla.vpn;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;

final class ProfileList {
    private ProfileList() {}
    static List<Profile> append(List<Profile> current,List<Profile> imported) {
        // Existing indices and order remain stable, including the active VPN.
        List<Profile> result=new ArrayList<>(current);
        java.util.Set<String> known=new java.util.HashSet<>();
        for(Profile p:current) known.add(p.raw);
        for(Profile p:imported) if(known.add(p.raw)) result.add(p);
        return result;
    }
    static boolean matchesProtocol(Profile profile,String protocol) {
        if(protocol==null || protocol.isEmpty()) return true;
        String actual=profile.protocol.toLowerCase(Locale.ROOT);
        String wanted=protocol.toLowerCase(Locale.ROOT);
        if("hysteria2".equals(wanted)) return "hysteria2".equals(actual)||"hy2".equals(actual);
        return wanted.equals(actual);
    }
    static int afterDelete(int oldIndex,int removed,int remaining) {
        if(remaining==0) return 0;
        if(oldIndex>removed) return oldIndex-1;
        return Math.max(0,Math.min(oldIndex,remaining-1));
    }
}
