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
