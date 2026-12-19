package pro.igla.vpn;

import android.content.Context;
import org.json.JSONObject;
import org.json.JSONArray;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;

/** Short-lived private preflight capture. Only fixed categories ever leave the cache. */
final class PreflightDiagnostics implements AutoCloseable {
    private CoreFileLog file;
    private CoreFileLog.Cursor cursor;
    private String status="не настроен";
    String configure(Context context,String config,boolean xray) {
        try {
            JSONObject root=new JSONObject(config);
            JSONObject log=root.optJSONObject("log");
            if(log==null){log=new JSONObject();root.put("log",log);}
            file=CoreFileLog.create(context.getCacheDir(),xray,"preflight-core-logs");
            CoreFileLog.configure(log,xray,file.files,CallLogPolicy.Level.INFO);
            if(xray)log.put("access","none");
            cursor=file.cursor();
            status="настроен";
            return root.toString();
        } catch(Exception failure) {
            close();status="недоступен";return config;
        }
    }
    String summary() {
        try {
            if(cursor==null)return "Журнал ядра: "+status;
            return summarize(cursor.read().entries);
        } catch(RuntimeException failure) {
            return "Журнал ядра: ошибка чтения";
        }
    }
    // Only native outbound HY2 certificate validation evidence; not target HTTPS,
    // generic TLS alerts, timeouts, or a failure of an explicitly configured pin.
    boolean hy2CertificateRejected() {
        try {
            if(cursor==null)return false;
            for(CallLogPolicy.Entry e:cursor.read().entries){
                String line=e.detail.toLowerCase(Locale.ROOT);
                if(line.contains("pin mismatch")||line.contains("pinned certificate")||line.contains("public key hash"))continue;
                if(!(line.contains("hysteria2")||line.contains("hysteria 2")||line.contains("proxy/hysteria")||line.contains("quic")))continue;
                if(line.contains("x509: certificate signed by unknown authority")
                    ||line.contains("x509: certificate has expired or is not yet valid")
                    ||line.contains("x509: certificate is valid for")
                    ||line.contains("x509: cannot validate certificate for")
                    ||line.contains("x509: certificate relies on legacy common name")
                    ||line.contains("tls: failed to verify certificate"))return true;
            }
        }catch(RuntimeException ignored){}
        return false;
    }
    private static String present(JSONObject obj,String key) {
        return obj!=null&&!obj.optString(key,"").isEmpty()?"задан":"по умолчанию";
    }
    private static String safeValue(String value,String... allowed){
        for(String item:allowed)if(item.equals(value))return item;
        return "другой";
    }
    private static String alpn(JSONObject tls){
        JSONArray values=tls==null?null:tls.optJSONArray("alpn");
        if(values==null||values.length()==0)return "по умолчанию";
        boolean h2=false,http=false,other=false;
        for(int i=0;i<values.length();i++){
            String value=values.optString(i);
            if("h2".equals(value))h2=true;else if("http/1.1".equals(value))http=true;else other=true;
        }
        return (h2?"h2 ":"")+(http?"http/1.1 ":"")+(other?"другой":"");
    }
    // Inspect the actual effective JSON, not the link; never emit hostnames,
    // service names, paths, tokens, keys or arbitrary JSON strings.
    static String configSummary(String config,boolean xray){
        try{
            JSONArray outbounds=new JSONObject(config).optJSONArray("outbounds");
            if(outbounds==null||outbounds.length()==0)return "Исходящий транспорт: не определён";
            StringBuilder out=new StringBuilder();
            for(int i=0;i<Math.min(4,outbounds.length());i++){
                JSONObject item=outbounds.optJSONObject(i);
                if(item==null)continue;
                String kind=safeValue(item.optString(xray?"protocol":"type"),"vless","vmess","trojan","shadowsocks","socks","hysteria","hysteria2","tuic","wireguard","ssh");
                if("другой".equals(kind))continue;
                JSONObject stream=xray?item.optJSONObject("streamSettings"):item.optJSONObject("transport");
                String transport=stream==null?"tcp":safeValue(stream.optString(xray?"network":"type","tcp"),"tcp","raw","ws","websocket","grpc","http","h2","httpupgrade","xhttp","kcp","hysteria");
                JSONObject tls=xray?(stream==null?null:stream.optJSONObject("tlsSettings")):item.optJSONObject("tls");
                String security=xray?(stream==null?"none":safeValue(stream.optString("security","none"),"none","tls","reality")):
                    (tls==null||!tls.optBoolean("enabled")?"none":tls.optJSONObject("reality")!=null&&tls.optJSONObject("reality").optBoolean("enabled")?"reality":"tls");
                if(xray&&"reality".equals(security)&&stream!=null)tls=stream.optJSONObject("realitySettings");
                if(out.length()>0)out.append("\n");
                out.append("Исходящий транспорт: ").append(kind).append(" / ").append(transport).append(" / ").append(security);
                if(!"none".equals(security))out.append(" · SNI: ").append(present(tls,xray?"serverName":"server_name")).append(" · ALPN: ").append(alpn(tls));
                if("grpc".equals(transport)){
                    JSONObject grpc=xray?stream.optJSONObject("grpcSettings"):stream;
                    out.append(" · serviceName: ").append(present(grpc,xray?"serviceName":"service_name"))
                        .append(" · authority: ").append(xray?present(grpc,"authority"):"не настраивается этим адаптером")
                        .append(" · mode: ").append(xray&&grpc!=null&&grpc.optBoolean("multiMode")?"multi":"обычный");
                }
            }
            return out.length()==0?"Исходящий транспорт: не определён":out.toString();
        }catch(Exception e){return "Исходящий транспорт: параметры недоступны";}
    }
    private static String nativeReason(String detail){
        if(detail.contains("x509: certificate signed by unknown authority"))return "TLS: неизвестный центр сертификации";
        if(detail.contains("x509: certificate has expired")||detail.contains("certificate has expired or is not yet valid"))return "TLS: срок действия сертификата";
        if(detail.contains("x509: certificate is valid for")||detail.contains("x509: cannot validate certificate for"))return "TLS: имя сертификата не совпадает";
        if(detail.contains("no application protocol")||detail.contains("alpn negotiation"))return "TLS: не согласован ALPN";
        if(detail.contains("tls: first record does not look like a tls handshake"))return "TLS: получен ответ другого протокола";
        if(detail.contains("remote error: tls: handshake failure"))return "TLS: удалённая сторона отклонила рукопожатие";
        if(detail.contains("tls: bad certificate"))return "TLS: удалённая сторона отклонила сертификат";
        if(detail.contains("grpc")||detail.contains("rpc error")){
            if(detail.contains("code = unimplemented")||detail.contains("unknown service"))return "gRPC: сервис не найден или не реализован";
            if(detail.contains("code = unauthenticated"))return "gRPC: отказ авторизации";
            if(detail.contains("code = permissiondenied"))return "gRPC: доступ запрещён";
            if(detail.contains("code = unavailable"))return "gRPC: сервис недоступен";
            if(detail.contains("http2:")||detail.contains("http/2")||detail.contains("server preface"))return "gRPC: ошибка HTTP/2";
        }
        return Checks.classify(detail);
    }
    static String summarize(List<CallLogPolicy.Entry> entries) {
        Map<String,Integer> counts=new LinkedHashMap<>();
        for(CallLogPolicy.Entry e:entries){
            String detail=e.detail.toLowerCase(Locale.ROOT);
            if(!"WEFA".contains(e.level)&&!detail.contains("failed")&&!detail.contains("error")&&!detail.contains("reject")&&!detail.contains("reset")&&!detail.contains("closed")&&!detail.contains("invalid")&&!detail.contains("eof"))continue;
            String category=nativeReason(detail);
            if(category==null)category="неклассифицированная ошибка (сведения ядра не позволяют определить причину)";
            if(detail.contains("reality"))category="REALITY · "+category;
            else if((detail.contains("grpc")||detail.contains("rpc error"))&&!category.startsWith("gRPC:"))category="gRPC · "+category;
            else if(detail.contains("vless"))category="VLESS · "+category;
            if((detail.contains("outbound/")||detail.contains("proxy/")||detail.contains("outbound connection"))&&(detail.contains("tls")||detail.contains("x509")||detail.contains("handshake")))category="Исходящее соединение ядра · "+category;
            counts.put(category,counts.getOrDefault(category,0)+1);
        }
        StringBuilder result=new StringBuilder("Журнал ядра: записей ").append(entries.size());
        if(counts.isEmpty())return result.append(" · причины отказа не зарегистрированы").toString();
        for(Map.Entry<String,Integer> e:counts.entrySet())result.append("\n").append(e.getKey()).append(": ").append(e.getValue());
        return result.toString();
    }
    @Override public void close(){if(file!=null){file.close();file=null;}cursor=null;}
}
