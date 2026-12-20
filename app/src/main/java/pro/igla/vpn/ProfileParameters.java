package pro.igla.vpn;

import org.json.JSONArray;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.StringJoiner;

/** Read-only presentation of the actual compiled proxy outbound/endpoint, never raw JSON. */
final class ProfileParameters {
    static final class Row {
        final String label, value;
        Row(String label, String value) { this.label=label; this.value=value; }
    }

    static List<Row> rows(String compiled, boolean xray, boolean reveal) throws org.json.JSONException {
        JSONObject root=new JSONObject(compiled);
        JSONObject proxy=proxy(root.optJSONArray("outbounds"));
        if(proxy==null)proxy=proxy(root.optJSONArray("endpoints"));
        if(proxy==null)throw new org.json.JSONException("Missing proxy outbound");
        List<Row> rows=new ArrayList<>();
        String kind=proxy.getString(xray?"protocol":"type");
        rows.add(new Row("Протокол",kind.toUpperCase(Locale.ROOT)));
        if(xray){
            flatten(proxy.optJSONObject("settings"),"","",reveal,rows);
            flatten(proxy.optJSONObject("streamSettings"),"Транспорт","streamSettings",reveal,rows);
        }else{
            // A plain sing-box TCP transport is represented by absence of a transport object.
            if(!proxy.has("transport"))rows.add(new Row("Транспорт",
                    "wireguard".equals(kind)?"UDP":("hysteria2".equals(kind)||"tuic".equals(kind))?"QUIC":"TCP"));
            if(!proxy.has("tls")&&!"wireguard".equals(kind))rows.add(new Row("TLS","Нет (поле отсутствует в конфигурации)"));
            flatten(proxy,"","",reveal,rows);
        }
        return rows;
    }
    /** Read actual subscribed fields independently of core compatibility. No defaults invented. */
    static List<Row> source(Profile profile) {
        List<Row> out=new ArrayList<>();
        out.add(new Row("Протокол",profile.protocol.toUpperCase(Locale.ROOT)));
        if(profile.isAwg()){
            AwgProfile awg=profile.awg();
            endpoint(out,awg.host,awg.port);
            out.add(new Row("Транспорт","UDP"));
            out.add(new Row("Ядро","AmneziaWG"));
            out.add(new Row("MTU",String.valueOf(awg.mtu)));
            for(AwgProfile.Address a:awg.addresses)out.add(new Row("Address",a.ip.getHostAddress()+"/"+a.prefix));
            for(java.net.InetAddress a:awg.dns)out.add(new Row("DNS",a.getHostAddress()));
            for(String line:profile.awgQuick().split("\\n")){
                String[] pair=line.split("=",2);
                if(pair.length!=2)continue;
                String key=pair[0].trim();
                if(key.toLowerCase(Locale.ROOT).contains("key"))continue;
                if(!java.util.Arrays.asList("address","dns","endpoint","mtu").contains(key.toLowerCase(Locale.ROOT)))
                    out.add(new Row(key,pair[1].trim()));
            }
            return out;
        }
        try{
            java.net.URI uri=java.net.URI.create(profile.raw);
            String kind=profile.protocol;
            if("vmess".equals(kind)){
                try{
                    JSONObject vm=new JSONObject(decodeBase64(payload(uri)));
                    // The VMess share format has distinct network and TCP header fields.
                    for(String key:new String[]{"add","port","id","net","type","tls","scy","aid","sni","host","path","alpn","fp","ps","v"})
                        if(vm.has(key)&&!vm.isNull(key))sourceValue(out,key,vm.get(key),true);
                    for(Iterator<String> it=vm.keys();it.hasNext();){
                        String key=it.next();
                        if(!java.util.Arrays.asList("add","port","id","net","type","tls","scy","aid","sni","host","path","alpn","fp","ps","v").contains(key))
                            sourceValue(out,key,vm.get(key),true);
                    }
                }catch(Exception invalid){
                    out.add(new Row("Исходные данные VMess (Base64)",payload(uri)));
                }
            }else if("ss".equals(kind)){
                String host=uri.getHost(),auth=uri.getUserInfo();int port=uri.getPort();
                try{
                    if(auth==null){
                        String decoded=decodeBase64(payload(uri));int at=decoded.lastIndexOf('@');
                        if(at<=0)throw new IllegalArgumentException("endpoint");
                        auth=decoded.substring(0,at);
                        java.net.URI endpoint=java.net.URI.create("ss://"+decoded.substring(at+1));
                        host=endpoint.getHost();port=endpoint.getPort();
                    }else if(!auth.contains(":"))auth=decodeBase64(auth);
                }catch(RuntimeException invalid){
                    // Preserve the supplied data even when the encoding is invalid.
                    if(auth==null)auth=payload(uri);
                }
                endpoint(out,host,port);
                if(auth!=null){
                    String[] pair=auth.split(":",2);
                    if(pair.length==2){out.add(new Row("Шифрование",pair[0]));out.add(new Row("Пароль",pair[1]));}
                    else out.add(new Row("Исходные данные авторизации",auth));
                }
            }else{
                endpoint(out,uri.getHost(),uri.getPort());
                String auth=uri.getUserInfo();
                if(auth!=null&&!auth.isEmpty()){
                    switch(kind){
                        case "vless":out.add(new Row("UUID / ID",auth));break;
                        case "wireguard":out.add(new Row("Приватный ключ",auth));break;
                        case "tuic":case "socks":case "ssh":
                            String[] pair=auth.split(":",2);
                            out.add(new Row("tuic".equals(kind)?"UUID / ID":"Имя пользователя",pair[0]));
                            if(pair.length==2)out.add(new Row("Пароль",pair[1]));
                            break;
                        default:out.add(new Row("Пароль",auth));
                    }
                }
            }
            String query=uri.getRawQuery();
            // java.net.URI may keep a query in the scheme-specific part for encoded links.
            if(query==null){String raw=uri.getRawSchemeSpecificPart();int question=raw.indexOf('?');if(question>=0)query=raw.substring(question+1);}
            if(query!=null)for(String item:query.split("&")){
                if(item.isEmpty())continue;
                String[] pair=item.split("=",2);
                String key=decodePercent(pair[0]),value=pair.length==2?decodePercent(pair[1]):"";
                if(("extra".equals(key)||"headers".equals(key)||"fm".equals(key))&&value.trim().startsWith("{")){
                    try{sourceValue(out,key,new JSONObject(value),false);continue;}catch(org.json.JSONException ignored){}
                }
                sourceValue(out,key,value,false);
            }
            if(uri.getFragment()!=null&&!uri.getFragment().isEmpty())out.add(new Row("Название",uri.getFragment()));
        }catch(Exception invalid){
            // Profile.parse already accepted this data. Do not lose it if a legacy encoding is unusual.
            out.add(new Row("Исходные данные профиля",profile.raw));
        }
        return out;
    }
    private static void endpoint(List<Row> out,String host,int port){
        if(host!=null&&!host.isEmpty())out.add(new Row("Адрес",host.replace("[","").replace("]","")));
        if(port>0)out.add(new Row("Порт",Integer.toString(port)));
    }
    private static String payload(java.net.URI uri){
        String value=uri.getSchemeSpecificPart();
        if(value.startsWith("//"))value=value.substring(2);
        return value.split("\\?",2)[0];
    }
    private static String decodeBase64(String value){
        return new String(java.util.Base64.getDecoder().decode(value.replace('-','+').replace('_','/')),java.nio.charset.StandardCharsets.UTF_8);
    }
    private static String decodePercent(String value){
        try{return java.net.URLDecoder.decode(value.replace("+","%2B"),"UTF-8");}
        catch(Exception malformed){return value;}
    }
    private static void sourceValue(List<Row> out,String key,Object value,boolean vmess){
        if(value==null||JSONObject.NULL.equals(value))return;
        String title;
        switch(key){
            case "add":title="Адрес";break;
            case "port":title="Порт";break;
            case "address":title="Адрес интерфейса";break;
            case "presharedkey":title="Предварительный ключ";break;
            case "net":case "network":title="Транспорт";break;
            case "type":title=vmess?"Тип заголовка":"Транспорт";break;
            case "headerType":title="Тип заголовка";break;
            case "tls":case "security":title="Защита";break;
            case "scy":title="Шифрование";break;
            case "aid":title="Alter ID";break;
            case "fp":title="Fingerprint";break;
            case "sni":title="SNI";break;
            case "pbk":case "publickey":title="Публичный ключ";break;
            case "sid":title="Short ID";break;
            case "ps":title="Название";break;
            case "v":title="Версия формата";break;
            default:title=label(key,"source."+key);
        }
        if(value instanceof JSONObject)flatten((JSONObject)value,title,"source."+key,true,out);
        else if(value instanceof JSONArray)array((JSONArray)value,title,"source."+key,key,true,out);
        else out.add(new Row(title,String.valueOf(value)));
    }
    private static JSONObject proxy(JSONArray entries){
        if(entries==null)return null;
        for(int i=0;i<entries.length();i++){
            JSONObject row=entries.optJSONObject(i);
            if(row!=null&&"proxy".equals(row.optString("tag")))return row;
        }
        return null;
    }
    private static void flatten(JSONObject object,String parent,String path,boolean reveal,List<Row> out){
        if(object==null)return;
        List<String> keys=new ArrayList<>();
        for(Iterator<String> it=object.keys();it.hasNext();)keys.add(it.next());
        keys.sort(Comparator.comparingInt(ProfileParameters::priority).thenComparing(k->k));
        for(String key:keys){
            if(path.isEmpty()&&("tag".equals(key)||"type".equals(key)||"protocol".equals(key)))continue;
            String nextPath=path.isEmpty()?key:path+"."+key;
            String title=label(key,nextPath);
            String nextLabel=parent.isEmpty()?title:parent+" · "+title;
            Object value=object.opt(key);
            if(value==null||JSONObject.NULL.equals(value))continue;
            if(value instanceof JSONObject)flatten((JSONObject)value,nextLabel,nextPath,reveal,out);
            else if(value instanceof JSONArray)array((JSONArray)value,nextLabel,nextPath,key,reveal,out);
            else out.add(new Row(nextLabel,format(value,key,nextPath,reveal)));
        }
    }
    private static void array(JSONArray array,String label,String path,String key,boolean reveal,List<Row> out){
        if(array.length()==0){out.add(new Row(label,"Пустой список"));return;}
        StringJoiner joined=new StringJoiner(", ");
        for(int i=0;i<array.length();i++){
            Object value=array.opt(i);
            if(value instanceof JSONObject)flatten((JSONObject)value,label+" "+(i+1),path,reveal,out);
            else if(value instanceof JSONArray)array((JSONArray)value,label+" "+(i+1),path,key,reveal,out);
            else if(value!=null&&!JSONObject.NULL.equals(value))joined.add(format(value,key,path,reveal));
        }
        if(joined.length()>0)out.add(new Row(label,joined.toString()));
    }
    private static int priority(String key){
        switch(key){
            case "server":case "address":case "endpoint":return 0;
            case "server_port":case "server_ports":case "port":return 1;
            case "id":case "uuid":case "username":case "user":case "password":return 2;
            case "network":case "type":return 3;
            case "security":case "method":case "flow":return 4;
            default:return 5;
        }
    }
    private static String format(Object value,String key,String path,boolean reveal){
        String s=String.valueOf(value);
        if(!reveal&&secret(key,path)&&!s.isEmpty())return "••••••••";
        if(value instanceof Boolean)return (Boolean)value?"Да":"Нет";
        return s.isEmpty()?"(пусто)":s;
    }
    private static boolean secret(String key,String path){
        if("password".equals(key)&&path.contains("realitySettings."))return false;
        switch(key.toLowerCase(Locale.ROOT)){
            case "id":case "uuid":case "password":case "pass":case "auth":
            case "private_key":case "secretkey":case "presharedkey":case "pre_shared_key":
            case "user":case "username":case "seed":case "shortid":case "short_id":return true;
            default:return false;
        }
    }
    private static String label(String key,String path){
        if("password".equals(key)&&path.contains("realitySettings."))return "Публичный ключ";
        switch(key){
            case "server":case "address":return "Адрес";
            case "endpoint":return "Адрес и порт";
            case "server_port":case "port":return "Порт";
            case "server_ports":return "Диапазоны портов";
            case "id":case "uuid":return "UUID / ID";
            case "user":case "username":return "Имя пользователя";
            case "pass":case "password":return "Пароль";
            case "auth":return "Авторизация";
            case "secretKey":case "private_key":return "Приватный ключ";
            case "preSharedKey":case "pre_shared_key":return "Предварительный ключ";
            case "publicKey":case "public_key":return "Публичный ключ";
            case "shortId":case "short_id":return "Short ID";
            case "security":return path.startsWith("streamSettings")?"Защита":"Шифрование";
            case "encryption":case "method":return "Шифрование";
            case "flow":return "Flow";
            case "network":case "type":return "Тип";
            case "transport":return "Транспорт";
            case "streamSettings":return "Транспорт";
            case "tls":case "tlsSettings":return "TLS";
            case "reality":case "realitySettings":return "REALITY";
            case "utls":return "uTLS";
            case "serverName":case "server_name":return "SNI";
            case "fingerprint":return "Fingerprint";
            case "alpn":return "ALPN";
            case "host":case "Host":return "Host";
            case "path":return "Путь";
            case "serviceName":case "service_name":return "Service name";
            case "authority":return "Authority";
            case "tcpSettings":return "TCP";
            case "wsSettings":return "WebSocket";
            case "grpcSettings":return "gRPC";
            case "xhttpSettings":return "XHTTP";
            case "kcpSettings":return "mKCP";
            case "finalmask":case "fm":return "Маска транспорта";
            case "fragmentPackets":return "Фрагментация · пакеты";
            case "fragmentLength":return "Фрагментация · размер";
            case "fragmentInterval":return "Фрагментация · интервал";
            case "noiseLength":return "Noise · размер";
            case "noiseDelay":return "Noise · интервал";
            case "ech":case "echConfigList":return "ECH";
            case "httpupgradeSettings":return "HTTP Upgrade";
            case "hysteriaSettings":return "Hysteria";
            case "version":return "Версия";
            case "enabled":return "Включено";
            case "insecure":return "Не проверять сертификат";
            case "peers":return "Участник";
            case "allowed_ips":return "Разрешённые IP";
            case "remoteDNS":return "DNS сервера";
            case "domain_resolver":return "Резолвер домена";
            case "mtu":return "MTU";
            case "alter_id":return "Alter ID";
            case "up_mbps":return "Загрузка вверх (Мбит/с)";
            case "down_mbps":return "Загрузка вниз (Мбит/с)";
            default:return key;
        }
    }
    private ProfileParameters(){}
}
