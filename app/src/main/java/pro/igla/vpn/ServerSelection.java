package pro.igla.vpn;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** A transient selection separate from active/selected VPN indices. Only stable,
 * hashed profile identities are retained, so filtering and list reordering are safe. */
final class ServerSelection {
    private final Set<String> ids=new LinkedHashSet<>();
    boolean active(){return !ids.isEmpty();}
    int count(){return ids.size();}
    boolean contains(Profile p){return active()&&ids.contains(ProfileList.identity(p));}
    void toggle(Profile p){
        String id=ProfileList.identity(p);
        if(!ids.add(id))ids.remove(id);
    }
    void clear(){ids.clear();}
    ArrayList<String> save(){return new ArrayList<>(ids);}
    void restore(Collection<String> stored){
        ids.clear();
        if(stored!=null)for(String id:stored)
            if(id!=null&&id.matches("[0-9a-f]{64}"))ids.add(id);
    }
    void retain(List<Profile> current){
        if(!active())return;
        Set<String> present=new LinkedHashSet<>();
        for(Profile p:current){
            String id=ProfileList.identity(p);
            if(ids.contains(id))present.add(id);
            if(present.size()==ids.size())break;
        }
        ids.retainAll(present);
    }
    List<Profile> snapshot(List<Profile> current){
        List<Profile> selected=new ArrayList<>();
        if(!active())return selected;
        Set<String> remaining=new LinkedHashSet<>(ids);
        for(Profile p:current){
            if(remaining.remove(ProfileList.identity(p)))selected.add(p);
            if(remaining.isEmpty())break;
        }
        return selected;
    }
}
