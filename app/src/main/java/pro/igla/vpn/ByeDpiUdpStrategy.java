package pro.igla.vpn;

import android.content.SharedPreferences;
import java.util.LinkedHashSet;
import java.util.Set;

/** Independent UDP fake count; AUTO never changes the TCP preset. */
final class ByeDpiUdpStrategy {
    static final int AUTO=-2, SHARED=-1;
    private static final String KEY="udp_fake_count";
    static int read(SharedPreferences prefs){
        try{
            int count=prefs.getInt(KEY,-1);
            return count>=AUTO&&count<=20?count:SHARED;
        }catch(ClassCastException invalid){return -1;}
    }
    static void save(SharedPreferences prefs,int count){
        if(count<AUTO||count>20)throw new IllegalArgumentException("Некорректная UDP-стратегия");
        prefs.edit().putInt(KEY,count).apply();
    }
    static String label(int count){
        return count==AUTO?"Авто (STUN)":count==SHARED?"Как TCP":count==0?"Без модификаций":"UDP fake "+count;
    }
    /** Last successful network identity (hashed, per boot); every reuse is re-probed. */
    static Set<Integer> candidates(SharedPreferences prefs,String network){
        Set<Integer> result=new LinkedHashSet<>();
        try{
            if(!network.isEmpty()&&network.equals(prefs.getString("udp_auto_network",""))){
                int cached=prefs.getInt("udp_auto_count",-1);
                if(cached>=0&&cached<=20)result.add(cached);
            }
        }catch(ClassCastException invalid){forget(prefs);}
        for(int count:new int[]{0,1,2,4,8,16,20})result.add(count);
        return result;
    }
    static void remember(SharedPreferences prefs,String network,int count){
        if(!network.isEmpty()&&count>=0&&count<=20)
            prefs.edit().putString("udp_auto_network",network).putInt("udp_auto_count",count).apply();
    }
    static void forget(SharedPreferences prefs){
        prefs.edit().remove("udp_auto_network").remove("udp_auto_count").apply();
    }
    private ByeDpiUdpStrategy(){}
}
