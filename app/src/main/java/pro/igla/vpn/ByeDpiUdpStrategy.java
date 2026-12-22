package pro.igla.vpn;

import android.content.SharedPreferences;

/** Independent UDP fake count. -1 preserves the selected TCP preset. */
final class ByeDpiUdpStrategy {
    private static final String KEY="udp_fake_count";
    static int read(SharedPreferences prefs){
        try{
            int count=prefs.getInt(KEY,-1);
            return count>=-1&&count<=20?count:-1;
        }catch(ClassCastException invalid){return -1;}
    }
    static void save(SharedPreferences prefs,int count){
        if(count< -1||count>20)throw new IllegalArgumentException("Некорректная UDP-стратегия");
        prefs.edit().putInt(KEY,count).apply();
    }
    static String label(int count){
        return count<0?"Как TCP":count==0?"Без модификаций":"UDP fake "+count;
    }
    private ByeDpiUdpStrategy(){}
}
