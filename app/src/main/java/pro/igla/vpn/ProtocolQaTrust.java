package pro.igla.vpn;

import android.content.Context;
import java.net.URI;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.json.*;

/** Dedicated loopback fixture CA; not available in a production build. */
final class ProtocolQaTrust {
    private ProtocolQaTrust(){}
    static String configure(Context ctx,Profile p,VpnEngine e,String config) throws XrayConfig.InvalidProfile {
        if(!BuildConfig.QA_PROXY_FIXTURE)return config;
        URI uri=URI.create(p.raw);
        int port=uri.getPort();
        if(!"10.0.2.2".equals(uri.getHost())||
            !(port==1191&&p.protocol.equals("trojan")||port==1192&&p.protocol.equals("hy2")||port==1193&&p.protocol.equals("tuic")||port==1195&&p.protocol.equals("vless")||port==1197&&p.protocol.equals("trojan")||port==1198&&p.protocol.equals("hy2")))return config;
        try(InputStream input=ctx.getAssets().open("qa-protocol-ca.crt")){
            java.io.ByteArrayOutputStream buf=new java.io.ByteArrayOutputStream();
            byte[] chunk=new byte[1024];int n;
            while((n=input.read(chunk))!=-1){if(buf.size()+n>8192)throw new java.io.IOException("fixture CA limit");buf.write(chunk,0,n);}
            String pem=new String(buf.toByteArray(),StandardCharsets.US_ASCII);
            if(!pem.startsWith("-----BEGIN CERTIFICATE-----"))throw new java.io.IOException("fixture CA");
            JSONObject root=new JSONObject(config),out=root.getJSONArray("outbounds").getJSONObject(0);
            if(e.usesHostTun()){
                JSONObject tls=out.getJSONObject("streamSettings").getJSONObject("tlsSettings");
                JSONArray lines=new JSONArray();
                for(String line:pem.trim().split("\\r?\\n"))lines.put(line);
                tls.put("certificates",new JSONArray().put(new JSONObject().put("usage","verify").put("certificate",lines)));
            }else{
                out.getJSONObject("tls").put("certificate",new JSONArray().put(pem));
            }
            return root.toString();
        }catch(Exception failure){throw new XrayConfig.InvalidProfile("QA protocol fixture certificate unavailable");}
    }
}
