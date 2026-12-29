package pro.igla.vpn;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyStore;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Relay credentials stay encrypted in SQLite (including scan backups).
 * Public metadata remains searchable; exported links require explicit user action. */
final class RelayRecordVault {
    private static final String ALIAS="igla_relay_records_v1",PREFIX="sealed-relay:";
    private static synchronized SecretKey key(boolean create)throws Exception{
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);
        if(store.containsAlias(ALIAS))return (SecretKey)store.getKey(ALIAS,null);
        if(!create)throw new IllegalStateException("Relay key unavailable");
        KeyGenerator g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());
        return g.generateKey();
    }
    static String seal(String id,String raw){
        try{
            Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,key(true));
            c.updateAAD(id.getBytes(StandardCharsets.UTF_8));
            return PREFIX+Base64.getEncoder().encodeToString(c.getIV())+"."+Base64.getEncoder().encodeToString(c.doFinal(raw.getBytes(StandardCharsets.UTF_8)));
        }catch(Exception failure){throw new IllegalStateException("Не удалось защитить данные relay");}
    }
    static String open(String id,String raw){
        if(!raw.startsWith(PREFIX))return raw;
        try{
            String[] parts=raw.substring(PREFIX.length()).split("\\.",-1);
            if(parts.length!=2)throw new IllegalArgumentException();
            Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,Base64.getDecoder().decode(parts[0])));
            c.updateAAD(id.getBytes(StandardCharsets.UTF_8));
            return new String(c.doFinal(Base64.getDecoder().decode(parts[1])),StandardCharsets.UTF_8);
        }catch(Exception failure){throw new IllegalStateException("Не удалось прочитать данные relay");}
    }
}
