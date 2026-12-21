package pro.igla.vpn;
import java.util.*;
import org.json.*;

/** Opt-in per-profile TCP options; do not change scanner timing or routing. */
final class SocketOptions {
    private SocketOptions(){}
    static final String[] KEYS={"socketTcpFastOpen","socketTcpMptcp","socketKeepAliveIdle","socketKeepAliveInterval"};
    static boolean has(Map<String,String> q){
        for(String key:KEYS)if(q.containsKey(key))return true;
        return false;
    }
    private static boolean bool(String value) throws XrayConfig.InvalidProfile{
        if("true".equalsIgnoreCase(value)||"1".equals(value))return true;
        if("false".equalsIgnoreCase(value)||"0".equals(value))return false;
        throw new XrayConfig.InvalidProfile("TCP: ожидается true/false");
    }
    private static int seconds(String value) throws XrayConfig.InvalidProfile{
        if(value==null||!value.matches("[0-9]{1,4}"))throw new XrayConfig.InvalidProfile("TCP Keep Alive: целое число секунд");
        int seconds=Integer.parseInt(value);
        if(seconds<1||seconds>3600)throw new XrayConfig.InvalidProfile("TCP Keep Alive: 1–3600 секунд");
        return seconds;
    }
    static void apply(JSONObject target,Map<String,String> q,String protocol,String network,boolean xray) throws JSONException,XrayConfig.InvalidProfile {
        if(!has(q))return;
        if(!Arrays.asList("vless","vmess","trojan","ss","shadowsocks","socks").contains(protocol)
            ||!Arrays.asList("tcp","raw").contains(network))
            throw new XrayConfig.InvalidProfile("TCP socket: только TCP профили VLESS/VMess/Trojan/SS/SOCKS");
        JSONObject opt=xray?new JSONObject():target;
        if(q.containsKey("socketTcpFastOpen"))opt.put(xray?"tcpFastOpen":"tcp_fast_open",bool(q.get("socketTcpFastOpen")));
        if(q.containsKey("socketTcpMptcp"))opt.put(xray?"tcpMptcp":"tcp_multi_path",bool(q.get("socketTcpMptcp")));
        if(q.containsKey("socketKeepAliveIdle")){
            int secs=seconds(q.get("socketKeepAliveIdle"));
            if(xray)opt.put("tcpKeepAliveIdle",secs);else opt.put("tcp_keep_alive",secs+"s");
        }
        if(q.containsKey("socketKeepAliveInterval")){
            int secs=seconds(q.get("socketKeepAliveInterval"));
            if(xray)opt.put("tcpKeepAliveInterval",secs);else opt.put("tcp_keep_alive_interval",secs+"s");
        }
        if(xray)target.put("sockopt",opt);
    }
}
