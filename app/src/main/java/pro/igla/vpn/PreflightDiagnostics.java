package pro.igla.vpn;

import android.content.Context;
import org.json.JSONObject;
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
    static String summarize(List<CallLogPolicy.Entry> entries) {
        Map<String,Integer> counts=new LinkedHashMap<>();
        for(CallLogPolicy.Entry e:entries){
            String detail=e.detail.toLowerCase(Locale.ROOT);
            if(!"WEFA".contains(e.level)&&!detail.contains("failed")&&!detail.contains("error")&&!detail.contains("reject")&&!detail.contains("reset")&&!detail.contains("closed")&&!detail.contains("invalid")&&!detail.contains("eof"))continue;
            String category=Checks.classify(detail);
            if(category==null)category="неклассифицированная ошибка";
            if(detail.contains("reality"))category="REALITY · "+category;
            else if(detail.contains("grpc"))category="gRPC · "+category;
            else if(detail.contains("vless"))category="VLESS · "+category;
            counts.put(category,counts.getOrDefault(category,0)+1);
        }
        StringBuilder result=new StringBuilder("Журнал ядра: записей ").append(entries.size());
        if(counts.isEmpty())return result.append(" · причины отказа не зарегистрированы").toString();
        for(Map.Entry<String,Integer> e:counts.entrySet())result.append("\n").append(e.getKey()).append(": ").append(e.getValue());
        return result.toString();
    }
    @Override public void close(){if(file!=null){file.close();file=null;}cursor=null;}
}
