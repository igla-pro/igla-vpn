package pro.igla.vpn;

import android.net.Network;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.Socket;

/** Prepare an unconnected physical-network socket before any outbound packet. */
final class LocalPhysicalSockets {
    private LocalPhysicalSockets(){}
    private static void check(TunnelService service,Network network)throws IOException{
        if(network==null||!network.equals(service.coreUnderlyingNetwork()))
            throw new IOException("physical network changed");
    }
    static void prepare(TunnelService service,Network network,Socket socket)throws IOException{
        check(service,network);
        // Android Socket can be lazy: reading an option creates its native FD.
        try{socket.getReuseAddress();}
        catch(IOException failure){throw new IOException("TCP: socket initialization failed",failure);}
        if(!service.protect(socket))throw new IOException("TCP: protect failed");
        try{network.bindSocket(socket);}
        catch(IOException failure){throw new IOException("TCP: bind failed",failure);}
        check(service,network);
    }
    static void prepare(TunnelService service,Network network,DatagramSocket socket)throws IOException{
        check(service,network);
        try{socket.getReuseAddress();}
        catch(IOException failure){throw new IOException("UDP: socket initialization failed",failure);}
        if(!service.protect(socket))throw new IOException("UDP: protect failed");
        try{network.bindSocket(socket);}
        catch(IOException failure){throw new IOException("UDP: bind failed",failure);}
        check(service,network);
    }
}
