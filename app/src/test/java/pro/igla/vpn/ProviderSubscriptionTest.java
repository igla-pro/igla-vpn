package pro.igla.vpn;
import org.junit.Test;
import org.json.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import okhttp3.*;
import static org.junit.Assert.*;

public class ProviderSubscriptionTest {
 private static final String ID="c05badbe-df6d-4bd9-841d-71bbf05db5ad";
 private static final String V="vless://"+ID+"@example.org:443?security=reality&flow=xtls-rprx-vision&publicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&shortId=abcd&serverName=example.org&fp=chrome#EU";
 private static final String X="vless://"+ID+"@example.org:443?security=tls&network=splithttp&mode=packet-up&path=%2Fqa&xPaddingBytes=100-500#XHTTP";
 private static final String T="trojan://qa%2Bpassword@example.org:443?security=tls&type=ws&path=%2Fws&sni=example.org#Тест";
 private static final String H="hy2://qa@example.org:443?obfs=salamander&obfs-password=qa-obfs&upMbps=20&downMbps=80#HY2";
 private static final String U="tuic://"+ID+":qa@example.org:443?congestionControl=bbr&udpRelayMode=native#TUIC";
 private static final String SS="ss://aes-256-gcm:qa%2Fpass@example.org:443#SS";
 private static Subscription.Result read(String raw){return Subscription.decodeResult(raw,Collections.emptyMap(),null);}
 private static String encode(String s,boolean url){return (url?Base64.getUrlEncoder().withoutPadding():Base64.getMimeEncoder(64,new byte[]{10})).encodeToString(s.getBytes(StandardCharsets.UTF_8));}
 @Test public void wrappedMixedProviderBodyAndCompilerMatrix()throws Exception{
  String plain=String.join("\r\n",V,X,T,H,U,SS);
  for(boolean url:new boolean[]{true,false}){
   Subscription.Result r=read("#profile-title: Example provider\n"+encode(plain,url));
   assertEquals("Example provider",r.metadata.values.get("profile-title"));
   assertEquals(6,r.profiles.size());
   assertEquals(read(plain).sourceId,r.sourceId);
   boolean[][] supported={{true,true},{true,false},{true,true},{false,true},{false,true},{true,true}};
   for(int i=0;i<6;i++){
    Profile p=r.profiles.get(i);
    for(int j=0;j<2;j++){
     boolean ok;
     try{if(j==0)XrayConfig.create(p);else SingBoxConfig.create(p);ok=true;}
     catch(XrayConfig.InvalidProfile e){ok=false;}
     assertEquals("compiler matrix "+i+"/"+j,supported[i][j],ok);
    }
   }
  }
 }
 @Test public void canonicalSchemeAndDedupPreserveCredentialAndTransport(){
  String upper=V.replace("vless://","VLESS://");
  Subscription.Result r=read(upper+"\n"+V+"\n"+X+"\n"+V.replace("shortId=abcd","shortId=beef"));
  assertEquals(4,r.profiles.size());
  assertEquals(V,r.profiles.get(0).raw);
  assertEquals(3,ProfileList.append(Collections.emptyList(),r.profiles).size());
 }
 @Test public void metadataNeverActivatesCommandsAndMalformedEntryReported()throws Exception{
  Subscription.Result r=read("#new-url: https://example.org/private-token\n#UseChunkFiles: true\n"+
    encode("#profile-description: Fixture\nvless://invalid:0\n"+T,true));
  assertEquals(1,r.profiles.size());
  assertTrue(r.metadata.obsoleteChunks);
  assertTrue(r.metadata.ignored>=3);
  String receipt=r.metadata.receipt(r,1,1).toString();
  assertFalse(receipt.contains("private-token"));assertFalse(receipt.contains("qa%2Bpassword"));
 }
 @Test public void httpHeaderMetadataAndEncodedBody()throws Exception{
  String url="https://example.org/sub";
  List<String> agents=new ArrayList<>();
  OkHttpClient client=new OkHttpClient.Builder().addInterceptor(chain->{
   agents.add(chain.request().header("User-Agent"));
   assertNull(chain.request().header("Authorization"));
   return new Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(200).message("QA")
    .header("subscription-name","Header title")
    .body(ResponseBody.create(MediaType.parse("text/plain"),"#profile-title: Body title\n"+encode(V+"\n"+H,true))).build();
  }).build();
  Subscription.Result r=Subscription.fetchWithClient(url,Subscription.validateUrl(url),client);
  assertEquals(Arrays.asList(Subscription.userAgent(false),Subscription.userAgent(true)),agents);
  assertEquals("Header title",r.metadata.values.get("profile-title"));assertEquals(2,r.profiles.size());
  assertEquals(SubscriptionSources.id(url),r.sourceId);
 }
 @Test public void rejectsUnsupportedDocumentsAndDoesNotImportEmbeddedBanner(){
  for(String raw:new String[]{"<html>error</html>","{\"outbounds\":[]}","not a subscription",encode("<html>"+V+"</html>",true),"#banner: "+V}){
   try{read(raw);fail("unsupported");}catch(IllegalArgumentException expected){}
  }
 }
}
