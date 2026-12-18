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
            if(!proxy.has("tls")&&!"wireguard".equals(kind))rows.add(new Row("TLS","Не задан"));
            flatten(proxy,"","",reveal,rows);
        }
        return rows;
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
        if(array.length()==0){out.add(new Row(label,"—"));return;}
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
        return s.isEmpty()?"—":s;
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
