package pro.igla.qaprobe;
import android.app.Activity;
import android.os.Bundle;
import android.os.SystemClock;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.util.Log;
import java.net.Socket;
import java.net.InetSocketAddress;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

public final class ProbeActivity extends Activity {
    private static final int SIZE=1048576;
    private static final int TIMEOUT=3000;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        String token=getIntent().getStringExtra("token");
        if(token==null || !token.matches("[a-z0-9]+")) { finish(); return; }
        String mode=getIntent().getStringExtra("mode");
        if(mode!=null){new Thread(()->policyProbe(token,mode)).start();return;}
        new Thread(()->{
            StringBuilder out=new StringBuilder();
            check(out,"IPv4","198.51.100.42",false);
            check(out,"IPv6","2001:db8::42",false);
            check(out,"TUN_TIMEOUT","198.51.100.42",true);
            try {
                File tmp=new File(getFilesDir(),token+".tmp");
                try(FileOutputStream f=new FileOutputStream(tmp)) { f.write(out.toString().getBytes(StandardCharsets.UTF_8)); }
                if(!tmp.renameTo(new File(getFilesDir(),token+".txt"))) throw new IOException("rename");
            } catch(IOException e) { Log.e("TunSpeedProbe","report write failed",e); }
            runOnUiThread(this::finish);
        }).start();
    }
    private void policyProbe(String token,String mode){
        String result;
        try{
            if("tls_speed".equals(mode)||"tls_timeout".equals(mode)){
                result=independentTlsSpeed("tls_timeout".equals(mode));
            }else if("policy_on".equals(mode)||"policy_off".equals(mode)){
                android.app.admin.DevicePolicyManager dpm=getSystemService(android.app.admin.DevicePolicyManager.class);
                android.content.ComponentName admin=new android.content.ComponentName(this,QaAdmin.class);
                if(!dpm.isDeviceOwnerApp(getPackageName()))throw new IOException("not device owner");
                boolean on="policy_on".equals(mode);
                dpm.setAlwaysOnVpnPackage(admin,on?"pro.igla.vpn":null,on);
                if(on!=("pro.igla.vpn".equals(dpm.getAlwaysOnVpnPackage(admin))))throw new IOException("policy mismatch");
                if(android.os.Build.VERSION.SDK_INT>=29&&on!=dpm.isAlwaysOnVpnLockdownEnabled(admin))throw new IOException("lockdown mismatch");
                result=on?"POLICY_ON":"POLICY_OFF";
            }else if("vpn".equals(mode)||"trip".equals(mode)){
                String path="trip".equals(mode)?"/geo-recovery-trip-"+token:"/geo-lockdown-"+token;
                if(!"GEO_PROXY_OK".equals(http(null,"198.51.100.42",80,path)))throw new IOException("IPv4 proxy response");
                if(!"trip".equals(mode)&&!"GEO_PROXY_OK".equals(http(null,"2001:db8::42",80,path)))throw new IOException("IPv6 proxy response");
                result="VPN_PASS";
            }else if("direct".equals(mode)||"blocked".equals(mode)){
                boolean direct=reachable(null,token);
                ConnectivityManager cm=getSystemService(ConnectivityManager.class);
                int checked=0;boolean bound=false;
                for(Network network:cm.getAllNetworks()){
                    NetworkCapabilities caps=cm.getNetworkCapabilities(network);
                    if(caps==null||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))continue;
                    checked++;bound|=reachable(network,token);
                }
                if("direct".equals(mode))result=direct&&bound?"DIRECT_PASS":"DIRECT_FAIL";
                else result=!direct&&!bound?"BLOCKED_PASS":"BLOCKED_FAIL";
                result+=" ordinary_networks="+checked;
            }else throw new IOException("unknown test mode");
        }catch(Exception e){result="FAIL "+e.getClass().getSimpleName()+" "+e.getMessage();}
        try{
            File tmp=new File(getFilesDir(),token+".tmp");
            try(FileOutputStream out=new FileOutputStream(tmp)){out.write(result.getBytes(StandardCharsets.US_ASCII));}
            if(!tmp.renameTo(new File(getFilesDir(),token+".txt")))throw new IOException("rename");
        }catch(IOException e){Log.e("TunSpeedProbe","policy report failed",e);}
        Log.i("TunSpeedProbe","LOCKDOWN_QA "+token+" "+result);
        runOnUiThread(this::finish);
    }
    // Only the debug QA invocation supplies the fixture CA. No trust bypass or direct fallback.
    private String independentTlsSpeed(boolean expectTimeout)throws Exception{
        java.security.KeyStore ks=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
        ks.load(null,null);
        try(InputStream in=getAssets().open("qa-tun.crt")){
            ks.setCertificateEntry("fixture",java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        javax.net.ssl.TrustManagerFactory tm=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        tm.init(ks);
        javax.net.ssl.SSLContext tls=javax.net.ssl.SSLContext.getInstance("TLS");
        tls.init(null,tm.getTrustManagers(),null);
        try{
            double speed=pro.igla.tunspeed.TunDownload.download(this,262144,()->false,
                new String[]{"https://198.51.100.42/100MB.bin"},tls.getSocketFactory());
            if(expectTimeout)throw new IOException("expected speed timeout");
            if(!(speed>0))throw new IOException("invalid speed");
            return "TLS_TUN_SPEED PASS";
        }catch(IOException failure){
            if(expectTimeout){
                for(Throwable cause=failure;cause!=null;cause=cause.getCause()){
                    if(cause instanceof SocketTimeoutException)return "TLS_TUN_TIMEOUT PASS";
                    if(cause.getCause()==cause)break;
                }
            }
            throw failure;
        }
    }
    private boolean reachable(Network network,String token){
        try{return "DIRECT_OK".equals(http(network,"10.0.2.2",18080,"/geo-lockdown-direct-"+token));}
        catch(IOException|RuntimeException denied){return false;}
    }
    private String http(Network network,String ip,int port,String path)throws IOException{
        try(Socket socket=new Socket()){
            if(network!=null)network.bindSocket(socket);
            socket.connect(new InetSocketAddress(ip,port),3000);socket.setSoTimeout(3000);
            socket.getOutputStream().write(("GET "+path+" HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            ByteArrayOutputStream response=new ByteArrayOutputStream();byte[] buf=new byte[512];
            while(response.size()<4096){int n=socket.getInputStream().read(buf);if(n<0)break;response.write(buf,0,n);
                String s=response.toString("US-ASCII");if(s.endsWith("\r\n\r\nDIRECT_OK")||s.endsWith("\r\n\r\nGEO_PROXY_OK"))return s.substring(s.indexOf("\r\n\r\n")+4);}
            throw new IOException("unexpected response");
        }
    }
    private void check(StringBuilder out,String label,String host,boolean stall) {
        String result;
        try { result=measure(host,stall); }
        catch(Exception e) { result="FAIL "+e.getClass().getSimpleName()+" "+e.getMessage(); }
        String line=label+" "+result;
        out.append(line).append('\n');
        Log.i("TunSpeedProbe",line);
    }
    private String measure(String host,boolean stall) throws Exception {
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        Network net=cm.getActiveNetwork();
        NetworkCapabilities caps=net==null?null:cm.getNetworkCapabilities(net);
        if(caps==null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("independent UID has no active VPN");
        long start=SystemClock.elapsedRealtime();
        try(Socket s=net.getSocketFactory().createSocket()) {
            s.connect(new InetSocketAddress(InetAddress.getByName(host),80),TIMEOUT);
            s.setSoTimeout(TIMEOUT);
            String h="GET "+(stall?"/stall":"/sample")+" HTTP/1.1\r\nHost: qa.invalid\r\nConnection: close\r\n\r\n";
            s.getOutputStream().write(h.getBytes(StandardCharsets.US_ASCII));
            InputStream in=new BufferedInputStream(s.getInputStream());
            ByteArrayOutputStream header=new ByteArrayOutputStream();
            int tail=0;
            while(header.size()<8192 && tail!=0x0d0a0d0a) {
                int b=in.read(); if(b<0) throw new EOFException("headers");
                header.write(b); tail=(tail<<8)|b;
            }
            String headers=header.toString("US-ASCII");
            int size=stall?262144:SIZE;
            if(tail!=0x0d0a0d0a || !headers.startsWith("HTTP/1.1 200 OK\r\n") ||
                !headers.toLowerCase(Locale.ROOT).contains("\r\ncontent-length: "+size+"\r\n"))
                throw new IOException("invalid fixture headers");
            long body=SystemClock.elapsedRealtime();
            if(stall) {
                try { in.read(); throw new IOException("expected body timeout"); }
                catch(SocketTimeoutException expected) {
                    long elapsed=SystemClock.elapsedRealtime()-body;
                    if(elapsed<2500 || elapsed>6500) throw new IOException("unexpected timeout "+elapsed);
                    return "PASS timeout_ms="+elapsed;
                }
            }
            byte[] buf=new byte[8192]; int total=0;
            while(total<size) {
                if(SystemClock.elapsedRealtime()-start>15000) throw new IOException("overall deadline");
                int n=in.read(buf,0,Math.min(buf.length,size-total));
                if(n<0) throw new EOFException("body "+total);
                for(int i=0;i<n;i++) if(buf[i]!='Q') throw new IOException("payload mismatch");
                total+=n;
            }
            if(!net.equals(cm.getActiveNetwork())) throw new IOException("VPN changed");
            long elapsed=Math.max(1,SystemClock.elapsedRealtime()-body);
            return String.format(Locale.ROOT,"PASS bytes=%d body_ms=%d total_ms=%d mbps=%.3f",total,elapsed,SystemClock.elapsedRealtime()-start,total*8.0/elapsed/1000);
        }
    }
}
