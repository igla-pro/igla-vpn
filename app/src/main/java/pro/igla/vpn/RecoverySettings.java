package pro.igla.vpn;

import java.util.*;
import org.json.*;

/** Bounded opt-in recovery. Persist only the stable hash, never duplicate credentials. */
final class RecoverySettings {
    final boolean enabled;
    final String backupId;
    final int retries,healthSeconds;
    final boolean monitorHandover;
    RecoverySettings(boolean enabled,String backupId,int retries) {this(enabled,backupId,retries,15,true);}
    RecoverySettings(boolean enabled,String backupId,int retries,int healthSeconds,boolean monitorHandover) {
        if(!Arrays.asList(15,30,60,120).contains(healthSeconds))throw new IllegalArgumentException("Некорректный интервал проверки");
        if(retries<1||retries>3)throw new IllegalArgumentException("Повторные попытки: от 1 до 3");
        this.enabled=enabled;this.backupId=Objects.requireNonNull(backupId);this.retries=retries;this.healthSeconds=healthSeconds;this.monitorHandover=monitorHandover;
    }
    static RecoverySettings defaults(){return new RecoverySettings(false,"",2,60,true);}
    String serialize() throws JSONException {
        return new JSONObject().put("version",1).put("enabled",enabled).put("backupId",backupId).put("retries",retries).put("healthSeconds",healthSeconds).put("monitorHandover",monitorHandover).toString();
    }
    static RecoverySettings deserialize(String raw) throws JSONException {
        JSONObject j=new JSONObject(raw);
        if(j.getInt("version")!=1)throw new JSONException("recovery settings version");
        return new RecoverySettings(j.getBoolean("enabled"),j.getString("backupId"),j.getInt("retries"),j.optInt("healthSeconds",15),j.optBoolean("monitorHandover",true));
    }
    int backupIndex(List<Profile> profiles,int primary) {
        if(!enabled||backupId.isEmpty())return -1;
        for(int i=0;i<profiles.size();i++)
            if(i!=primary&&backupId.equals(ProfileList.identity(profiles.get(i))))return i;
        return -1;
    }
    List<Integer> attempts(List<Profile> profiles,int primary) {
        List<Integer> result=new ArrayList<>();
        if(!enabled||primary<0||primary>=profiles.size())return result;
        for(int i=0;i<retries;i++)result.add(primary);
        int backup=backupIndex(profiles,primary);
        if(backup>=0)result.add(backup);
        return result;
    }
}
