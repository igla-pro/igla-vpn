package pro.igla.vpn;

import java.util.*;
import android.content.SharedPreferences;

/** Data-only catalog from ByeByeDPI, validated against pinned ciadpi main (97bdf6b).
 * Never accepts process, socket, path or arbitrary file options. */
final class ByeDpiPresets {
    static final String CONNECTION="connection_preset", SCAN="scan_preset", VPN_CONNECTION="vpn_connection_preset_v1";
    static String vpnPreset(SharedPreferences prefs){
        return prefs.getString(VPN_CONNECTION,prefs.getString(CONNECTION,prefs.getString(SCAN,"")));
    }
    // Snapshot the legacy shared value before any profile can be edited.
    static void migrateProfiles(SharedPreferences prefs){
        String legacy=prefs.getString(CONNECTION,prefs.getString(SCAN,""));
        SharedPreferences.Editor edit=prefs.edit();
        if(!prefs.contains(CONNECTION))edit.putString(CONNECTION,legacy);
        if(!prefs.contains(SCAN))edit.putString(SCAN,legacy);
        if(!prefs.contains(VPN_CONNECTION))edit.putString(VPN_CONNECTION,legacy);
        if(!prefs.contains(ByeDpiUdpPolicy.VPN_POLICY))edit.putString(ByeDpiUdpPolicy.VPN_POLICY,ByeDpiUdpPolicy.read(prefs).combined().name());
        edit.apply();
    }
    static final String SOURCE="https://raw.githubusercontent.com/romanvht/ByeByeDPI/master/app/src/main/assets/proxytest_strategies.list";
    static final String BUNDLED=String.join("\n",
        "-s3:5:2+sm -f-200 -Qr -a1 -At,r,s,c -d1 -s4+sm -s8+sm -d10:3:4+sm -a1 -At,r,s,c -o2 -f-30 -At,r,s,c -Mh -r6+s -s2:7:2+sm -s16:6:3+sm -f-250 -a1 -At,r,s,c -s3+sm -s6+sm -s7+sm -q30+sm -a1",
        "-d1 -d3:5:3+s -r1+s -a1",
        "-q2 -s4 -s3+s -r3+s -s5+s -s6+s -s7+s -s9+s -Mh,d,r -a1 -At,r,s,c -s2+s -r2+s -d4+s -d5+s -s6+s -s7+s -d8+s -a1",
        "-o1 -a1 -At,r,s,c -s1 -s5+s -s10+s -s15+s -s20+s -r1+s -a1 -At,r,s,c -s1 -s5+s -s10+s -s15+s -s20+s -a1",
        "-n {sni} -Qr -s1+sm -f-204 -a1 -At,r,s,c -d1 -s3+s -s5+s -a1 -At,r,s,c -o2 -f-43 -a1 -At,r,s,c -r6 -Mh -s1+s -s3+sm -a1",
        "-n {sni} -Qr -f-205 -a1 -At,r,s,c -s1:3:2+sm -a1 -At,r,s,c -s5:8:2+sm -a1 -At,r,s,c -d3 -q7 -r6 -Mh -f-43 -a1",
        "-d1+s -s50+s -a1 -At,r,s,c -f20 -r2+s -a1 -At,r,s,c -d2 -s1+s -s5+s -s10+s -s15+s -s25+s -s35+s -s50+s -s60+s -a1",
        "-o1 -a1 -At,r,s,c -f-1 -a1 -At,r,s,c -d1+sm -a1 -At,r,s,c -n {sni} -Qr -f1 -d1+sm -s2+sm -S -a1",
        "-d1 -q2 -a1 -At,r,s,c -s5 -o1+s -d3+s -s6+s -d9+s -s12+s -d15+s -s20+s -d25+s -s30+s -d35+s -a1",
        "-f1+nm -t6 -a1 -At,r,s,c -s1+sm -a1 -At,r,s,c -s5+sm -a1 -At,r,s,c -d3 -q7 -r6 -Mh -a1",
        "-d1 -s1+s -d3+s -s6+s -d9+s -s12+s -d15+s -s20+s -d25+s -s30+s -d35+s -a1",
        "-d1 -s1+s -d2+s -s3+s -d6+s -s12+s -d14+s -s20+s -d24+s -s30+s -a1",
        "-o1 -a1 -At,r,s,c -f-1 -a1 -At,r,s,c -o1 -a1 -At,r,s,c -r1+s -f-1 -t6 -a1",
        "-d1 -s1+s -s3+s -s6+s -s9+s -s12+s -s15+s -s20+s -s30+s -a1",
        "-d1 -d3+s -s5+s -d6+s -s7+s -d8+s -s10+s -a1 -t12 -At,r,s,c -r6",
        "-q1 -f2 -q3+h -n {sni} -Qr -r1+s -t15 -a1",
        "-n {sni} -o2 -d2:5:2+h -o50+s -f-4 -r2+s -a1",
        "-f-1 -Qr -a1 -At,r,s,c -r1+s -d8+s -a1",
        "-r-1+s -s3:7:2+sm -d16:3:1+sm -o20+sm -f300+s -f-1 -Qr -a1",
        "-o2 -O4 -a1 -At,r,s,c -s5 -o1+s -r20+s -a1",
        "-o1 -r-5+se -a1 -At,r,s,c -d1 -n {sni} -Qr -f-1 -a1",
        "-f-1 -a1",
        "-n {sni} -Qr -d2 -o3 -f6 -d11 -f9+hm -t7 -a1",
        "-r5+s -s25+s -a1 -At,r,s,c -s50 -r5+s -s50+s -a1",
        "-d1 -d3+s -s6+s -d9+s -s20+s -d25+s -s30+s -a1",
        "-d9+s -q20+s -s25+s -t5 -a1 -At,r,s,c -r1+s -a1",
        "-q1+s -o5+s -s14+s -s29+s -s30+s -f-1 -S -a1",
        "-d1 -s1+s -o2+s -r1+s -e1 -m1 -f-1 -t2 -a1",
        "-d1 -o2 -a1 -At,r,s,c -o1 -a1 -At,r,s,c -f-1 -r1+s -a1",
        "-d1 -s4 -d8 -s1+s -d5+s -s10+s -d20+s -a1",
        "-f-1 -n {sni} -Qr -r6 -t4 -a1",
        "-d5+sm -t4 -a1",
        "-o1 -a1 -At,r,s,c -q1 -a1 -At,r,s,c -f-1 -r1+s -a1",
        "-q1 -a1 -At,r,s,c -o1 -a1 -At,r,s,c -f-1 -r1+s -a1",
        "-s4+s -r9+s -a1",
        "-o1 -r1+s -s1+s -d3+s -a1",
        "-q1+s -o5+s -s29+s -f-1 -S -a1",
        "-n {sni} -Qr -m2 -f-1 -a1",
        "-d1 -s1+s -r1+s -f-1 -t8 -a1",
        "-o1 -a1 -At,r,s,c -f1+nm -t6 -a1",
        "-n {sni} -Qr -f-1 -r1+s -a1",
        "-n {sni} -Qr -d1 -f-1 -a1",
        "-s1 -d3+s -a1 -At,r,s,c -r1+s -a1",
        "-f-1 -t8 -n {sni} -a1",
        "-f64+se -n {sni} -t5 -a1",
        "-o1 -a1 -At,r,s,c -d1 -a1",
        "-d1+s -r6 -a1",
        "-r8 -o2 -s7 -q4+s -a1",
        "-o1 -f-1 -r-5+se -a1",
        "-o2 -d6+s -q5+hm -a1",
        "-s5+s -s35+s -m3 -a1",
        "-f-1+sm -t7 -m2 -a1",
        "-o1 -r-5+se -a1",
        "-o1+s -d3+s -a1",
        "-o1 -s4 -s6 -a1",
        "-q1 -r25+s -a1",
        "-d1 -s3+s -a1",
        "-o3 -d7 -a1",
        "-d7 -a1");

    static final class Entry {
        final String name,raw,reason; final ByeDpiScanner.Strategy strategy;
        Entry(String name,String raw,ByeDpiScanner.Strategy strategy,String reason){
            this.name=name;this.raw=raw;this.strategy=strategy;this.reason=reason;
        }
        String key(){return name+"|"+raw;}
        String label(){return name+" · "+raw+(reason.isEmpty()?"":" · "+reason);}
    }
    static List<Entry> external(String body){
        if(body.length()>32768)throw new IllegalArgumentException("Каталог слишком большой");
        Set<String> unique=new LinkedHashSet<>();
        List<Entry> list=new ArrayList<>();
        for(String line:body.split("\n")){
            String raw=line.trim().replaceAll("\\s+"," ");
            if(raw.isEmpty()||!unique.add(raw))continue;
            if(raw.length()>1024||list.size()>=200||raw.codePoints().anyMatch(Character::isISOControl))
                throw new IllegalArgumentException("Некорректный каталог");
            String label="ByeByeDPI #"+(list.size()+1);
            try{list.add(new Entry(label,raw,parseCompact(label,raw),""));}
            catch(IllegalArgumentException e){list.add(new Entry(label,raw,null,e.getMessage()));}
        }
        if(list.isEmpty())throw new IllegalArgumentException("Пустой каталог");
        return list;
    }
    // Local startup test uses the same grammar as connection and scan.
    static ByeDpiScanner.Strategy nativeProbe(Entry entry){
        return resolve(parseCompact(entry.name,entry.raw),"example.org");
    }
    static ByeDpiScanner.Strategy parseCompact(String name,String raw){
        List<String> args=new ArrayList<>();
        String[] tokens=raw.split(" ");
        for(int i=0;i<tokens.length;i++){
            String token=tokens[i];
            if(token.equals("-n")||token.startsWith("-n")&&token.length()>2){
                String value=token.length()>2?token.substring(2):++i<tokens.length?tokens[i]:"";
                if(!"{sni}".equals(value)&&!validSni(value))throw new IllegalArgumentException("Некорректный fake SNI");
                args.add("-n");args.add(value);continue;
            }
            if(token.equals("-S")){args.add(token);continue;}
            if(token.length()<3||token.charAt(0)!='-')throw new IllegalArgumentException("Неподдерживаемый параметр: "+token);
            char flag=token.charAt(1);String value=token.substring(2);
            boolean valid;
            if("sdorqfO".indexOf(flag)>=0)valid=value.matches("-?[0-9]{1,3}(:[0-9]{1,2}:[0-9]{1,2})?(\\+[shn][emrs]?)?");
            else if("atm".indexOf(flag)>=0)valid=value.matches("[0-9]{1,3}")&&Integer.parseInt(value)<=255&&(!value.equals("0")||flag=='a');
            else if(flag=='A')valid=value.matches("[trsnc](,[trsnc])*");
            else if(flag=='M')valid=value.matches("[rhd](,[rhd])*");
            else if(flag=='Q')valid=value.matches("[ro](,[ro])*");
            else if(flag=='e')valid=value.matches("[0-9]");
            else valid=false;
            if(!valid)throw new IllegalArgumentException("Параметр вне проверенной грамматики: "+token);
            args.add(token);
        }
        if(args.isEmpty()||args.size()>64)throw new IllegalArgumentException("Некорректная стратегия");
        return new ByeDpiScanner.Strategy(name,args);
    }
    static boolean validSni(String value){
        if(value==null||value.length()>253||!value.contains(".")||value.matches("[0-9.]+"))return false;
        for(String label:value.split("\\.",-1))
            if(!label.matches("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"))return false;
        return true;
    }
    static final String MISSING_SNI="Этот пресет требует доменное имя SNI";
    static String normalizeSni(String value){
        if(value==null)return "";
        String name=value.trim();
        if(name.endsWith("."))name=name.substring(0,name.length()-1);
        try{name=java.net.IDN.toASCII(name,java.net.IDN.USE_STD3_ASCII_RULES).toLowerCase(java.util.Locale.ROOT);}
        catch(IllegalArgumentException invalid){return "";}
        return validSni(name)?name:"";
    }
    static final class MissingSni extends IllegalArgumentException {
        MissingSni(){super(MISSING_SNI);}
    }
    static ByeDpiScanner.Strategy resolve(ByeDpiScanner.Strategy template,String sni){
        if(template==null||!template.args.contains("{sni}"))return template;
        sni=normalizeSni(sni);
        if(sni.isEmpty())throw new MissingSni();
        List<String> args=new ArrayList<>();
        for(String arg:template.args)args.add("{sni}".equals(arg)?sni:arg);
        return new ByeDpiScanner.Strategy(template.name,args);
    }
    static List<Entry> entries(SharedPreferences prefs){
        List<Entry> out=new ArrayList<>();
        for(ByeDpiScanner.Strategy strategy:ByeDpiCatalog.merged(prefs,prefs.getString("strategies",ByeDpiScanner.DEFAULT_STRATEGIES))){
            out.add(new Entry(strategy.name,String.join(" ",strategy.args),strategy,""));
        }
        out.addAll(external(prefs.getString("external_presets",BUNDLED)));return out;
    }
    static ByeDpiScanner.Strategy selected(String key){
        if(key==null||key.isEmpty())return null;
        int sep=key.indexOf('|');
        if(sep<=0||sep>60||key.length()>1100)throw new IllegalArgumentException("Некорректный пресет");
        String name=key.substring(0,sep),raw=key.substring(sep+1);
        if(name.startsWith("ByeByeDPI #"))return parseCompact(name,raw);
        return ByeDpiScanner.strategies(key).get(0);
    }
    static String title(String key){return key.isEmpty()?"Авто":key.substring(0,Math.max(0,key.indexOf('|')));}
}
