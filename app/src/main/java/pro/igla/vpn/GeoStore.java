package pro.igla.vpn;

import android.content.Context;
import java.io.*;
import java.net.*;
import java.security.*;
import java.nio.file.*;
import java.util.*;

/** Immutable, app-private data snapshot. No native rebuild, user-supplied
 * paths or arbitrary remote rules. Catalog generations remain immutable. */
final class GeoStore {
    static final String VERSION="geo-20261215-v1";
    static final String QA="geo-qa-092";
    static final long LIMIT=64L*1024*1024;
    static Set<String> assetNames(){return new LinkedHashSet<>(ASSETS.keySet());}
    private static final class Asset {
        final String name,url,hash;
        Asset(String name,String url,String hash){this.name=name;this.url=url;this.hash=hash;}
    }
    private static final Map<String,Asset> ASSETS=new LinkedHashMap<>();
    private static void add(String name,String url,String sha){ASSETS.put(name,new Asset(name,url,sha));}
    static {
        add("geoip.dat","https://github.com/v2fly/geoip/releases/download/202612050636/geoip.dat","abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579");
        add("geosite.dat","https://github.com/v2fly/domain-list-community/releases/download/20261215090911/dlc.dat","07289bd272656454bea236b3a9366aff01cf1886ebba2534e9218402c8522047");
        add("geoip-de.srs","https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-de.srs","e2de9a1b0e0e8af1e697fac126a6d212e30469a53873c452c19a61e6de3651ac");
        add("geoip-ru.srs","https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-ru.srs","77bc1d9328af24e5e79cac3e0c6e6964695a7049c4d65e4beea858f0845595eb");
        add("geoip-ua.srs","https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-ua.srs","1b10398961592ee5fb89cc2e8330a822d5a6fee52ba36eef165b89133719b4a7");
        add("geoip-us.srs","https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-us.srs","b0ac12d2f0899f93f68b4a6e119fb97d1fdf3e50a05c92e1a96e07d239d5efcf");
        add("geoip-cn.srs","https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-cn.srs","d6e50145ad38551756968453daa4477a4b8446870db93d4720fe1a2e5a390592");
        add("geosite-category-ads-all.srs","https://raw.githubusercontent.com/SagerNet/sing-geosite/29e228229b5fa1a076f5bb02105788a294b3ddbb/geosite-category-ads-all.srs","09ee1b95769b26b8f7efc636f53026d9dc80ce22444221e848bc6602044f70c4");
        add("geosite-category-ru.srs","https://raw.githubusercontent.com/SagerNet/sing-geosite/29e228229b5fa1a076f5bb02105788a294b3ddbb/geosite-category-ru.srs","db80c555ebd6caf61b01a663997e3dce14e79c18816394149cf474f31ff84960");
        add("geosite-cn.srs","https://raw.githubusercontent.com/SagerNet/sing-geosite/29e228229b5fa1a076f5bb02105788a294b3ddbb/geosite-cn.srs","7e8af1a752b147a7783b4cc9d9f0b08eaa612d7ded51dbd69d6ded9d9d2e28c9");
        add("geosite-google.srs","https://raw.githubusercontent.com/SagerNet/sing-geosite/29e228229b5fa1a076f5bb02105788a294b3ddbb/geosite-google.srs","9e2bf0ecc4b259a7d284b78ae1e51e105e396ecb09a164d4bf10ad5ce4e63252");
        add("geosite-telegram.srs","https://raw.githubusercontent.com/SagerNet/sing-geosite/29e228229b5fa1a076f5bb02105788a294b3ddbb/geosite-telegram.srs","df9790ad68a8e9f9f586ce3658e0b68c1f06486af110f777988ff438d72f8001");
        add("geosite-youtube.srs","https://raw.githubusercontent.com/SagerNet/sing-geosite/29e228229b5fa1a076f5bb02105788a294b3ddbb/geosite-youtube.srs","f83d78439f04b59796f51e16183be70b4e3af1bc8e38991791d90ac8940d0dfd");
    }
    private GeoStore(){}
    static boolean supported(RoutingSettings.Kind kind,String value){
        return ASSETS.containsKey(kind.name().toLowerCase(Locale.ROOT)+"-"+value+".srs");
    }
    static boolean needed(RoutingSettings routing){
        for(RoutingSettings.Rule r:routing.effectiveRules())if(r.kind==RoutingSettings.Kind.GEOIP||r.kind==RoutingSettings.Kind.GEOSITE)return true;
        for(RoutingSettings.Rule r:routing.activeUdpRules())if(r.kind==RoutingSettings.Kind.GEOIP||r.kind==RoutingSettings.Kind.GEOSITE)return true;
        return false;
    }
    static String status(Context c){
        String dynamic=GeoUpdateStore.status(c.getFilesDir());
        if(dynamic!=null)return dynamic;
        return new File(c.getFilesDir(),VERSION).isDirectory()?"Установлена версия "+VERSION:"Геобазы не установлены";
    }
    static final class Snapshot {
        final File directory;
        final boolean qa,provider;
        private final Set<String> checked=new HashSet<>();
        private final Map<String,String> hashes;
        Snapshot(File directory,boolean qa){this(directory,qa,null);}
        Snapshot(File directory,boolean qa,Map<String,String> hashes){this(directory,qa,hashes,false);}
        Snapshot(File directory,boolean qa,Map<String,String> hashes,boolean provider){this.directory=directory;this.qa=qa;this.hashes=hashes;this.provider=provider;}
        private File file(String name)throws IOException{
            File file=new File(directory,name);
            if(!file.isFile()||file.length()==0||file.length()>LIMIT)throw new IOException("Геобаза отсутствует или повреждена: "+name);
            if(!qa&&!checked.contains(name)){
                Asset a=ASSETS.get(name);
                String expected=hashes==null?(a==null?null:a.hash):hashes.get(name);
                if(expected==null||!expected.equals(hash(file)))throw new IOException("Контрольная сумма геобазы не совпадает: "+name);
                checked.add(name);
            }
            return file;
        }
        String reference(RoutingSettings.Rule rule,boolean xray)throws IOException{
            if(!provider&&!supported(rule.kind,rule.value))throw new IOException("Нет подтверждённой категории: "+rule.value);
            String kind=rule.kind.name().toLowerCase(Locale.ROOT);
            if(provider)file(kind+"-"+rule.value+".json");
            if(xray){
                File f=file(kind+".dat");
                return "ext:"+directory.getName()+"/"+f.getName()+":"+rule.value;
            }
            return file(kind+"-"+rule.value+(qa||provider?".json":".srs")).getAbsolutePath();
        }
        String format(){return qa||provider?"source":"binary";}
    }
    static Snapshot open(Context c)throws IOException{
        File qaDir=new File(c.getFilesDir(),QA);
        if(BuildConfig.QA_PROXY_FIXTURE&&qaDir.isDirectory())return new Snapshot(qaDir,true);
        Snapshot dynamic=GeoUpdateStore.open(c.getFilesDir());
        if(dynamic!=null)return dynamic;
        File dir=new File(c.getFilesDir(),VERSION);
        if(!dir.isDirectory())throw new IOException("Установите геобазы в настройках маршрутизации");
        return new Snapshot(dir,false);
    }
    private static MessageDigest digest()throws IOException{
        try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException e){throw new IOException(e);}
    }
    private static String hex(byte[] bytes){
        StringBuilder b=new StringBuilder();for(byte v:bytes)b.append(String.format(Locale.ROOT,"%02x",v&255));return b.toString();
    }
    static String hash(File f)throws IOException{
        MessageDigest md=digest();
        try(InputStream in=new FileInputStream(f)){byte[] buf=new byte[32768];for(int n;(n=in.read(buf))!=-1;)md.update(buf,0,n);}
        return hex(md.digest());
    }
    private static boolean allowed(URL url){
        String host=url.getHost().toLowerCase(Locale.ROOT);
        return "https".equals(url.getProtocol())&&url.getUserInfo()==null&&(url.getPort()==-1||url.getPort()==443)&&
            (host.equals("github.com")||host.equals("raw.githubusercontent.com")||host.equals("release-assets.githubusercontent.com")||host.equals("objects.githubusercontent.com"));
    }
    private static void fetch(Asset asset,File dest)throws IOException{
        URL url=new URL(asset.url);
        for(int redirect=0;redirect<5;redirect++){
            if(!allowed(url))throw new IOException("Запрещённый адрес загрузки");
            HttpURLConnection c=(HttpURLConnection)url.openConnection(java.net.Proxy.NO_PROXY);
            c.setInstanceFollowRedirects(false);c.setConnectTimeout(15000);c.setReadTimeout(20000);c.setRequestProperty("Accept-Encoding","identity");
            try{
                int code=c.getResponseCode();
                if(code>=300&&code<400){
                    String next=c.getHeaderField("Location");if(next==null)throw new IOException("Редирект без адреса");url=new URL(url,next);continue;
                }
                if(code!=200||c.getContentLengthLong()>LIMIT)throw new IOException("Не удалось загрузить "+asset.name+" (HTTP "+code+")");
                MessageDigest md=digest();long size=0;long deadline=android.os.SystemClock.elapsedRealtime()+180000;
                try(InputStream in=c.getInputStream();FileOutputStream out=new FileOutputStream(dest)){
                    byte[] b=new byte[32768];for(int n;(n=in.read(b))!=-1;){
                        size+=n;if(size>LIMIT||android.os.SystemClock.elapsedRealtime()>deadline)throw new IOException("Лимит загрузки");
                        out.write(b,0,n);md.update(b,0,n);
                    }out.getFD().sync();
                }
                if(size==0||!asset.hash.equals(hex(md.digest())))throw new IOException("SHA-256 не совпадает: "+asset.name);
                return;
            }finally{c.disconnect();}
        }
        throw new IOException("Слишком много перенаправлений");
    }
    static synchronized void install(Context c)throws IOException{
        File base=c.getFilesDir(),target=new File(base,VERSION);
        if(target.isDirectory()){
            // Immutable snapshots are never edited beneath a running engine.
            for(Asset a:ASSETS.values()){
                File p=new File(target,a.name);
                if(!p.isFile()||p.length()>LIMIT||!a.hash.equals(hash(p)))
                    throw new IOException("Повреждён снимок геобаз; требуется восстановление в следующей версии");
            }
            return;
        }
        File staging=Files.createTempDirectory(base.toPath(),"geo-stage-").toFile();
        try{
            for(Asset a:ASSETS.values())fetch(a,new File(staging,a.name));
            Files.move(staging.toPath(),target.toPath(),StandardCopyOption.ATOMIC_MOVE);
        }finally{
            File[] files=staging.listFiles();if(files!=null)for(File p:files)p.delete();staging.delete();
        }
    }
}
