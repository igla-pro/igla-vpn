package pro.igla.tunspeed;

import java.io.IOException;
import java.net.URI;
import java.util.concurrent.atomic.AtomicInteger;

/** Shared HTTPS measurement sources for TUN and per-profile proxy probes. */
public final class SpeedEndpoints {
    private static final String OVH="https://lil1-rbx.speedtest.network.ovh.net/files/100Mb.dat";
    private static final String LEASEWEB="https://speedtest.ams1.nl.leaseweb.net/100mb.bin";
    private static final String AKAMAI="https://speedtest.frankfurt.linode.com/100MB-frankfurt.bin";
    private static final String CF="https://speed.cloudflare.com/__down";
    private static final String FSN="https://fsn1-speed.hetzner.com/100MB.bin";
    private static final String NBG="https://nbg1-speed.hetzner.com/100MB.bin";
    private static final String HEL="https://hel1-speed.hetzner.com/100MB.bin";
    private static final String[] PROVIDERS={OVH,LEASEWEB,AKAMAI,FSN,CF};
    private static final AtomicInteger NEXT=new AtomicInteger();
    private SpeedEndpoints() {}

    /** Each batch has three different providers, with a rotating starting point. */
    public static String[] batchUrls() {
        int start=Math.floorMod(NEXT.getAndIncrement(),PROVIDERS.length);
        return new String[]{PROVIDERS[start],PROVIDERS[(start+1)%PROVIDERS.length],
            PROVIDERS[(start+2)%PROVIDERS.length]};
    }
    public static String[] manualUrls() {
        return new String[]{OVH,LEASEWEB,AKAMAI,CF,FSN,NBG,HEL};
    }
    public static String host(String target) { return URI.create(target).getHost(); }
    public static String[] rangeHosts() {
        return new String[]{host(FSN),host(NBG),host(HEL),host(OVH),host(LEASEWEB),host(AKAMAI)};
    }
    public static boolean sized(String target) { return CF.equals(target); }
    public static String requestUrl(String target,int size) {
        return sized(target)?target+"?bytes="+size:target;
    }
    public static boolean validRange(int size,String range,long length,String encoding) {
        if(size<=0 || length!=size || !identity(encoding) || range==null)return false;
        String prefix="bytes 0-"+(size-1)+"/";
        if(!range.startsWith(prefix))return false;
        String total=range.substring(prefix.length());
        if(!total.matches("[0-9]+"))return false;
        try { return Long.parseLong(total)>=size; }
        catch(NumberFormatException invalid) { return false; }
    }
    private static boolean identity(String encoding) {
        return encoding==null || "identity".equalsIgnoreCase(encoding);
    }
    public static final class HttpStatusFailure extends IOException {
        public final int status;
        public HttpStatusFailure(int status) { super("HTTP "+status);this.status=status; }
    }
    public static void validateResponse(boolean sized,int code,int size,String range,long length,String encoding) throws IOException {
        if(code!=(sized?200:206)) {
            if(!sized && code==200)throw new IOException("speed endpoint range unsupported");
            throw new HttpStatusFailure(code);
        }
        if(sized ? !identity(encoding) || (length!=-1 && length!=size)
                 : !validRange(size,range,length,encoding))
            throw new IOException("speed endpoint range unsupported");
    }
}
