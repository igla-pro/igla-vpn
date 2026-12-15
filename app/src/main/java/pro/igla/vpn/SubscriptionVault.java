package pro.igla.vpn;
import java.security.KeyStore;
import java.nio.charset.StandardCharsets;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.SecretKey;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.util.Base64;

/** User-approved subscription URLs are authenticated and encrypted at rest. */
final class SubscriptionVault {
 private static final String ALIAS="igla_subscription_sources_v1";
 private static synchronized SecretKey key(boolean create)throws Exception{
  KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);
  if(store.containsAlias(ALIAS))return (SecretKey)store.getKey(ALIAS,null);
  if(!create)throw new java.security.GeneralSecurityException("Subscription key missing");
  KeyGenerator gen=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
  gen.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
   .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());
  return gen.generateKey();
 }
 static String seal(String id,String url)throws Exception{
  Subscription.validateUrl(url);
  if(!SubscriptionSources.id(url).equals(id))throw new IllegalArgumentException("Subscription identity mismatch");
  Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
  cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(id.getBytes(StandardCharsets.UTF_8));
  return Base64.getEncoder().encodeToString(cipher.getIV())+"."+Base64.getEncoder().encodeToString(cipher.doFinal(url.getBytes(StandardCharsets.UTF_8)));
 }
 static String open(String id,String envelope)throws Exception{
  String[] parts=envelope.split("\\.",-1);
  if(parts.length!=2||envelope.length()>24000)throw new java.security.GeneralSecurityException("Invalid subscription envelope");
  byte[] iv=Base64.getDecoder().decode(parts[0]),encrypted=Base64.getDecoder().decode(parts[1]);
  if(iv.length!=12)throw new java.security.GeneralSecurityException("Invalid subscription IV");
  Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
  cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,iv));cipher.updateAAD(id.getBytes(StandardCharsets.UTF_8));
  String url=new String(cipher.doFinal(encrypted),StandardCharsets.UTF_8);
  Subscription.validateUrl(url);
  if(!SubscriptionSources.id(url).equals(id))throw new java.security.GeneralSecurityException("Subscription identity mismatch");
  return url;
 }
}
