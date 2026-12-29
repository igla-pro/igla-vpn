package pro.igla.vpn;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.GeneralSecurityException;
import java.io.*;
import java.text.SimpleDateFormat;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import okhttp3.*;

/** Private path-style S3 mailbox. Only the configured provider's API is used. */
final class CloudRelay {
    static final int MAX_FRAME=8274;
    final String host,bucket,prefix,region,access,secret;
    private CloudRelay(String host,String bucket,String prefix,String region,String access,String secret){
        this.host=host;this.bucket=bucket;this.prefix=prefix;this.region=region;this.access=access;this.secret=secret;
    }
    static boolean mode(String m){return RelaySettings.S3.equals(m)||RelaySettings.YANDEX.equals(m)||RelaySettings.VK.equals(m)||RelaySettings.SELECTEL.equals(m);}
    static String hint(String m){
        if(RelaySettings.S3.equals(m))return presetHint(0);
        String domain=RelaySettings.YANDEX.equals(m)?"storage.yandexcloud.net":RelaySettings.VK.equals(m)?"hb.vkcloud-storage.ru":"s3.ru-1.storage.selcloud.ru";
        return "s3://ACCESS:SECRET@"+domain+"/bucket/prefix?region="+(RelaySettings.YANDEX.equals(m)?"ru-central1":"REGION");
    }
    static final String[] PRESETS={"Свой S3 endpoint","Amazon S3","Cloudflare R2","Yandex Cloud","VK Cloud","Selectel","Backblaze B2","Wasabi"};
    static String presetHint(int i){
        String[] hosts={"s3.example.org","s3.us-east-1.amazonaws.com","ACCOUNT.r2.cloudflarestorage.com","storage.yandexcloud.net","hb.vkcloud-storage.ru","s3.ru-1.storage.selcloud.ru","s3.us-west-004.backblazeb2.com","s3.us-east-1.wasabisys.com"};
        String[] regions={"REGION","us-east-1","auto","ru-central1","REGION","ru-1","us-west-004","us-east-1"};
        return "s3://ACCESS:SECRET@"+hosts[i]+"/bucket/prefix?region="+regions[i];
    }
    static CloudRelay parse(String mode,String endpoint){
        try{
            URI u=new URI(endpoint.trim());String h=u.getHost(),q=u.getRawQuery(),p=u.getPath(),creds=u.getUserInfo();
            if(!"s3".equals(u.getScheme())||u.getPort()!=-1||u.getFragment()!=null||h==null||!h.equals(h.toLowerCase(Locale.ROOT))||q==null||!q.matches("region=[a-z0-9-]{1,32}"))throw new IllegalArgumentException();
            boolean allowed=RelaySettings.YANDEX.equals(mode)?"storage.yandexcloud.net".equals(h):RelaySettings.VK.equals(mode)?h.matches("hb(?:\\.[a-z0-9-]+)?\\.vkcloud-storage\\.ru"):RelaySettings.SELECTEL.equals(mode)?h.matches("s3\\.[a-z0-9-]+\\.storage\\.selcloud\\.ru"):false;
            if(RelaySettings.S3.equals(mode)){
                Subscription.validateUrl("https://"+h+"/");
                allowed=CdnTransport.validDomain(h)&&!h.matches("[0-9.]+");
            }
            if(!allowed||p==null||!p.matches("/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]/[A-Za-z0-9_-]{1,64}"))throw new IllegalArgumentException();
            int colon=creds==null?-1:creds.indexOf(':');if(colon<1)throw new IllegalArgumentException();
            String access=creds.substring(0,colon),secret=creds.substring(colon+1),region=q.substring(7);
            if(!access.matches("[A-Za-z0-9_-]{1,128}")||!secret.matches("[!-~]{1,256}")||(RelaySettings.YANDEX.equals(mode)&&!"ru-central1".equals(region)))throw new IllegalArgumentException();
            String[] parts=p.substring(1).split("/");
            return new CloudRelay(h,parts[0],parts[1],region,access,secret);
        }catch(Exception invalid){throw new IllegalArgumentException("S3: укажите API endpoint провайдера, bucket/prefix, region и ключи доступа");}
    }
    static String hex(byte[] b){
        StringBuilder s=new StringBuilder(b.length*2);for(byte x:b)s.append(Character.forDigit((x>>>4)&15,16)).append(Character.forDigit(x&15,16));return s.toString();
    }
    static byte[] sha(byte[] b)throws GeneralSecurityException{return MessageDigest.getInstance("SHA-256").digest(b);}
    static byte[] hmac(byte[] key,String str)throws GeneralSecurityException{
        Mac m=Mac.getInstance("HmacSHA256");m.init(new SecretKeySpec(key,"HmacSHA256"));return m.doFinal(str.getBytes(StandardCharsets.UTF_8));
    }
    private Request request(String method,String object,byte[] body)throws IOException{
        try{
            SimpleDateFormat fmt=new SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'",Locale.US);fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
            String date=fmt.format(new Date()),day=date.substring(0,8),scope=day+"/"+region+"/s3/aws4_request";
            String path="/"+bucket+"/"+prefix+"/"+object,hash=hex(sha(body)),signed="host;x-amz-content-sha256;x-amz-date";
            String canonical=method+"\n"+path+"\n\nhost:"+host+"\nx-amz-content-sha256:"+hash+"\nx-amz-date:"+date+"\n\n"+signed+"\n"+hash;
            String toSign="AWS4-HMAC-SHA256\n"+date+"\n"+scope+"\n"+hex(sha(canonical.getBytes(StandardCharsets.UTF_8)));
            byte[] k=hmac(hmac(hmac(hmac(("AWS4"+secret).getBytes(StandardCharsets.UTF_8),day),region),"s3"),"aws4_request");
            String auth="AWS4-HMAC-SHA256 Credential="+access+"/"+scope+", SignedHeaders="+signed+", Signature="+hex(hmac(k,toSign));
            RequestBody payload="PUT".equals(method)?RequestBody.create(MediaType.parse("application/octet-stream"),body):null;
            return new Request.Builder().url("https://"+host+path).header("x-amz-content-sha256",hash).header("x-amz-date",date).header("Authorization",auth)
                .header("Cache-Control","no-store").method(method,payload).build();
        }catch(GeneralSecurityException e){throw new IOException("S3: signing failed",e);}
    }
    interface Check{void check()throws IOException;}
    byte[] exchange(OkHttpClient client,String id,byte[] data,Check check)throws IOException{
        if(!id.matches("[0-9a-f]{32}")||data.length>MAX_FRAME)throw new IOException("S3: invalid mailbox frame");
        byte[] empty=new byte[0];check.check();
        try(Response r=client.newCall(request("PUT","q/"+id,data)).execute()){
            if(r.code()!=200&&r.code()!=201&&r.code()!=204)throw new IOException("S3 PUT: HTTP "+r.code());
        }
        long deadline=android.os.SystemClock.elapsedRealtime()+15000;
        while(android.os.SystemClock.elapsedRealtime()<deadline){
            check.check();
            byte[] result=null;
            try(Response r=client.newCall(request("GET","r/"+id,empty)).execute()){
                if(r.code()==200&&r.body()!=null){
                    try(InputStream in=r.body().byteStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                        byte[] buf=new byte[4096];int n;while((n=in.read(buf))!=-1){if(out.size()+n>MAX_FRAME)throw new IOException("S3: oversized reply");out.write(buf,0,n);}result=out.toByteArray();
                    }
                }else if(r.code()!=404)throw new IOException("S3 GET: HTTP "+r.code());
            }
            if(result!=null)return result;
            try{Thread.sleep(500);}catch(InterruptedException stop){Thread.currentThread().interrupt();throw new IOException("S3: cancelled");}
        }
        throw new IOException("S3: response timeout");
    }
    void cleanup(OkHttpClient client,String id){
        try(Response ignored=client.newCall(request("DELETE","r/"+id,new byte[0])).execute()){}catch(IOException|RuntimeException ignored){}
    }
}

