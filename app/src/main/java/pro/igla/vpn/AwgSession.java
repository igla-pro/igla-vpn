package pro.igla.vpn;

import android.net.Network;
import android.os.ParcelFileDescriptor;
import org.amnezia.awg.GoBackend;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;

/** Native handle owned by the service's serial worker. Go owns only a duplicated TUN fd. */
final class AwgSession implements AutoCloseable {
    private int handle=-1;
    static boolean available(android.content.Context c){
        return new java.io.File(c.getApplicationInfo().nativeLibraryDir,"libwg-go.so").isFile();
    }
    void start(TunnelService service,int borrowedFd,AwgProfile profile,Network underlying,InetAddress endpoint)throws IOException{
        if(handle>=0)throw new IOException("AWG already running");
        // Force JNI loading before giving ownership of any descriptor to Go.
        GoBackend.awgVersion();
        int fd;
        try(ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(borrowedFd)){fd=copy.detachFd();}
        try{handle=GoBackend.awgTurnOn("igla-awg",fd,profile.uapi(endpoint));}
        catch(LinkageError failure){
            try(ParcelFileDescriptor ignored=ParcelFileDescriptor.adoptFd(fd)){}
            throw failure;
        }
        if(handle<0)throw new IOException("AWG: ядро отклонило профиль");
        try{
            int v4=GoBackend.awgGetSocketV4(handle),v6=GoBackend.awgGetSocketV6(handle);
            if((endpoint instanceof Inet4Address?v4:v6)<0)throw new IOException("AWG: отсутствует UDP-сокет");
            protect(service,underlying,v4);protect(service,underlying,v6);
        }catch(IOException|RuntimeException|LinkageError failure){close();throw failure;}
    }
    private static void protect(TunnelService service,Network underlying,int fd)throws IOException{
        if(fd<0)return;
        if(!service.protect(fd))throw new IOException("AWG: защита сокета VPN отклонена");
        try(ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(fd)){underlying.bindSocket(copy.getFileDescriptor());}
    }
    boolean handshake(){
        if(handle<0)return false;
        String state=GoBackend.awgGetConfig(handle);
        if(state==null)return false;
        // UAPI contains secrets: never log, persist or return it to the UI.
        for(String row:state.split("\n"))if(row.startsWith("last_handshake_time_sec=")){
            try{if(Long.parseLong(row.substring("last_handshake_time_sec=".length()))>0)return true;}
            catch(NumberFormatException ignored){}
        }
        return false;
    }
    @Override public void close(){
        if(handle>=0){int old=handle;handle=-1;GoBackend.awgTurnOff(old);}
    }
}
