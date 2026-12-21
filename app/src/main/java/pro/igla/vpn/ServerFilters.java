package pro.igla.vpn;

import java.util.*;
import java.util.function.Predicate;

/** Each comma-separated category is an OR; independent categories combine by AND.
 * Empty means unrestricted, including values introduced by future protocols. */
final class ServerFilters {
    private ServerFilters(){}
    static Set<String> values(String encoded){
        Set<String> out=new LinkedHashSet<>();
        if(encoded!=null)for(String value:encoded.split(","))if(!value.isEmpty())out.add(value);
        return out;
    }
    static boolean any(String encoded,Predicate<String> matches){
        Set<String> selected=values(encoded);
        if(selected.isEmpty())return true;
        for(String value:selected)if(matches.test(value))return true;
        return false;
    }
    static String encode(Set<String> selected,String[] available){
        List<String> ordered=new ArrayList<>();
        for(String value:available)if(!value.isEmpty()&&selected.contains(value))ordered.add(value);
        return ordered.size()==available.length-1?"":String.join(",",ordered);
    }
    static boolean security(String selected,List<String> tokens){
        return any(selected,value->"none".equals(value)?!tokens.contains("TLS")&&!tokens.contains("REALITY"):tokens.contains(value));
    }
    static boolean flow(String selected,List<String> tokens){
        return any(selected,value->"none".equals(value)?!tokens.contains("Vision"):tokens.contains(value));
    }
    static boolean byeDpi(String selected,boolean compatible){
        return any(selected,value->compatible?"yes".equals(value):"no".equals(value));
    }
}
