package pro.igla.vpn;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Base64;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;

/** Operator-owned fixed upstream relay; token encrypted at rest, no default service. */
final class RelaySettings {
    static final String DNS="dns_tunnel", API="api_relay";
    private static final String ALIAS="igla_relay_credentials_v1";
    final String mode,endpoint,origin,keyHex;
    RelaySettings(String mode,String endpoint,String origin,String keyHex){
        if(!DNS.equals(mode)&&!API.equals(mode))throw new IllegalArgumentException("Неизвестный транспорт relay");
        this.mode=mode;
        this.origin=origin.trim().toLowerCase(Locale.ROOT);
        this.keyHex=keyHex.trim().toLowerCase(Locale.ROOT);
        if(!CdnTransport.validDomain(this.origin)||!this.keyHex.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Укажите домен источника и ключ из 64 hex-символов");
        if(DNS.equals(mode)){
            this.endpoint=endpoint.trim().toLowerCase(Locale.ROOT).replaceFirst("\\.$","");
            if(this.endpoint.length()>64||!CdnTransport.validDomain(this.endpoint))
                throw new IllegalArgumentException("Укажите делегированный DNS-домен до 64 символов");
        }else{
            try{
                URL u=Subscription.validateUrl(endpoint.trim());
                if(!"/v1/relay".equals(u.getPath())||u.getQuery()!=null)throw new IllegalArgumentException();
                this.endpoint=u.toExternalForm();
            }catch(Exception invalid){throw new IllegalArgumentException("Укажите HTTPS API вида https://host/v1/relay");}
        }
    }
    byte[] key(){
        byte[] key=new byte[32];for(int i=0;i<key.length;i++)key[i]=(byte)Integer.parseInt(keyHex.substring(i*2,i*2+2),16);
        return key;
    }
    private static synchronized SecretKey secret(boolean create)throws Exception{
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        if(ks.containsAlias(ALIAS))return (SecretKey)ks.getKey(ALIAS,null);
        if(!create)throw new java.security.GeneralSecurityException("Relay key missing");
        KeyGenerator g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());
        return g.generateKey();
    }
    private static String pref(String mode){return "subscription_relay_"+mode+"_v1";}
    static void save(Context c,RelaySettings settings){
        try{
            String name=pref(settings.mode);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,secret(true));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            String data=new JSONObject().put("endpoint",settings.endpoint).put("origin",settings.origin).put("key",settings.keyHex).toString();
            String sealed=Base64.getEncoder().encodeToString(cipher.getIV())+"."+Base64.getEncoder().encodeToString(cipher.doFinal(data.getBytes(StandardCharsets.UTF_8)));
            if(!c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).edit().putString(name,sealed)
                .putString("subscription_transport_v2",settings.mode).putBoolean("subscription_ech_v1",false).commit())throw new IllegalStateException();
        }catch(Exception unavailable){throw new IllegalStateException("Не удалось сохранить параметры relay");}
    }
    static RelaySettings read(Context c,String mode){
        try{
            String name=pref(mode);
            String data=c.getSharedPreferences("igla_settings",Context.MODE_PRIVATE).getString(name,null);
            if(data==null)return null;
            String[] p=data.split("\\.",-1);
            if(p.length!=2||data.length()>16000)throw new IllegalArgumentException();
            byte[] iv=Base64.getDecoder().decode(p[0]);if(iv.length!=12)throw new IllegalArgumentException();
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,secret(false),new GCMParameterSpec(128,iv));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            JSONObject j=new JSONObject(new String(cipher.doFinal(Base64.getDecoder().decode(p[1])),StandardCharsets.UTF_8));
            return new RelaySettings(mode,j.getString("endpoint"),j.getString("origin"),j.getString("key"));
        }catch(Exception invalid){throw new IllegalStateException("Не удалось прочитать параметры relay");}
    }
}
