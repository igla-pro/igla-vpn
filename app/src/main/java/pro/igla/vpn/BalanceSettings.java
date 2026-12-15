package pro.igla.vpn;

import java.util.*;
import org.json.*;

/** Session-level server selection. Never load balances individual flows or
 * trusts an old success without a fresh connection preflight. */
final class BalanceSettings {
    enum Mode { LATENCY, SPEED, ROUND_ROBIN }
    final Mode mode;
    final int attempts;
    BalanceSettings(Mode mode,int attempts) {
        if(attempts<1||attempts>5)throw new IllegalArgumentException("Автовыбор: от 1 до 5 серверов");
        this.mode=Objects.requireNonNull(mode);this.attempts=attempts;
    }
    static BalanceSettings defaults(){return new BalanceSettings(Mode.LATENCY,3);}
    String serialize() throws JSONException {
        return new JSONObject().put("version",1).put("mode",mode.name()).put("attempts",attempts).toString();
    }
    static BalanceSettings deserialize(String raw) throws JSONException {
        JSONObject j=new JSONObject(raw);
        if(j.getInt("version")!=1)throw new JSONException("balance settings version");
        return new BalanceSettings(Mode.valueOf(j.getString("mode")),j.getInt("attempts"));
    }
    List<Integer> plan(int size,int previous,Map<Integer,ScanPolicy.Result> results) {
        List<Integer> indices=new ArrayList<>();
        for(int i=0;i<size;i++){
            ScanPolicy.Result r=results.get(i);
            if(r!=null&&r.verdict==ScanPolicy.Verdict.GOOD&&r.ms>=0&&Double.isFinite(r.mbps)&&r.mbps>0)
                indices.add(i);
        }
        if(mode==Mode.LATENCY)indices.sort(Comparator.comparingLong((Integer i)->results.get(i).ms)
            .thenComparing(Comparator.comparingDouble((Integer i)->results.get(i).mbps).reversed()).thenComparingInt(i->i));
        else if(mode==Mode.SPEED)indices.sort(Comparator.comparingDouble((Integer i)->results.get(i).mbps).reversed()
            .thenComparingLong(i->results.get(i).ms).thenComparingInt(i->i));
        else if(previous>=0&&previous<size)
            indices.sort(Comparator.comparingLong(i->((long)i-previous-1+size)%size));
        return new ArrayList<>(indices.subList(0,Math.min(attempts,indices.size())));
    }
}
