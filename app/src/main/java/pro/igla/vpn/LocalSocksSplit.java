package pro.igla.vpn;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.Semaphore;

/** Authenticated loopback selector. CONNECT and UDP ASSOCIATE go to their
 * respective local ByeDPI processes. UDP packets go to the upstream's
 * loopback relay, never to a destination address from this Java bridge. */
final class LocalSocksSplit implements AutoCloseable {
    final String user=UUID.randomUUID().toString().replace("-","");
    final String pass=UUID.randomUUID().toString().replace("-","");
    private final int tcp,udp;
    private final ServerSocket listener;
    private final Set<Socket> sockets=new HashSet<>();
    private final Semaphore slots=new Semaphore(48);
    private volatile boolean closed;
    LocalSocksSplit(int tcp,int udp)throws IOException{
        if(tcp<1||tcp>65535||udp<1||udp>65535)throw new IOException("SOCKS: invalid local ports");
        this.tcp=tcp;this.udp=udp;
        listener=new ServerSocket();
        try{listener.bind(new InetSocketAddress("127.0.0.1",0),16);}
        catch(IOException e){listener.close();throw e;}
        Thread accept=new Thread(this::accept,"igla-socks-split");accept.setDaemon(true);accept.start();
    }
    int port(){return listener.getLocalPort();}
    boolean isRunning(){return !closed&&!listener.isClosed();}
    private synchronized boolean register(Socket s){
        if(closed){quiet(s);return false;}
        sockets.add(s);return true;
    }
    private synchronized void release(Socket s){if(s!=null){sockets.remove(s);quiet(s);}}
    private static void quiet(Socket s){try{s.close();}catch(IOException ignored){}}
    private void accept(){
        try{
            while(!closed){
                Socket client=listener.accept();
                if(!slots.tryAcquire()){quiet(client);continue;}
                if(!register(client)){slots.release();continue;}
                Thread worker=new Thread(()->{try{serve(client);}finally{slots.release();}},"igla-socks-session");
                worker.setDaemon(true);worker.start();
            }
        }catch(IOException failure){close();}
    }
    private static byte[] read(InputStream in,int size)throws IOException{
        byte[] b=new byte[size];new DataInputStream(in).readFully(b);return b;
    }
    private static int one(InputStream in)throws IOException{
        int n=in.read();if(n<0)throw new EOFException();return n;
    }
    private static boolean equalsAscii(String expected,byte[] actual){
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),actual);
    }
    private void authenticate(InputStream in,OutputStream out)throws IOException{
        if(one(in)!=5)throw new IOException("SOCKS version");
        byte[] methods=read(in,one(in));boolean auth=false;
        for(byte m:methods)if(m==2)auth=true;
        out.write(new byte[]{5,(byte)(auth?2:255)});out.flush();
        if(!auth)throw new IOException("SOCKS auth required");
        if(one(in)!=1)throw new IOException("SOCKS auth version");
        byte[] u=read(in,one(in)),p=read(in,one(in));
        boolean ok=equalsAscii(user,u)&equalsAscii(pass,p);
        out.write(new byte[]{1,(byte)(ok?0:1)});out.flush();
        if(!ok)throw new IOException("SOCKS bad credentials");
    }
    /** Read a complete SOCKS request/response, including variable-length address. */
    private static byte[] frame(InputStream in)throws IOException{
        byte[] head=read(in,4);
        if(head[0]!=5||head[2]!=0)throw new IOException("SOCKS header");
        ByteArrayOutputStream out=new ByteArrayOutputStream(262);out.write(head);
        int n;
        switch(head[3]&255){
            case 1:n=4;break;
            case 4:n=16;break;
            case 3:n=one(in);if(n==0)throw new IOException("SOCKS domain");out.write(n);break;
            default:throw new IOException("SOCKS address");
        }
        out.write(read(in,n+2));return out.toByteArray();
    }
    private static void reply(OutputStream out,int code)throws IOException{
        out.write(new byte[]{5,(byte)code,0,1,0,0,0,0,0,0});out.flush();
    }
    private void serve(Socket client){
        Socket upstream=null;Thread reverse=null;
        try{
            client.setSoTimeout(10000);InputStream in=client.getInputStream();OutputStream out=client.getOutputStream();
            authenticate(in,out);
            byte[] request=frame(in);int cmd=request[1]&255;
            if(cmd!=1&&cmd!=3){reply(out,7);return;}
            upstream=new Socket();if(!register(upstream))return;
            upstream.connect(new InetSocketAddress("127.0.0.1",cmd==1?tcp:udp),3000);
            upstream.setSoTimeout(10000);
            InputStream from=upstream.getInputStream();OutputStream to=upstream.getOutputStream();
            to.write(new byte[]{5,1,0});to.flush();
            if(one(from)!=5||one(from)!=0){reply(out,1);return;}
            to.write(request);to.flush();byte[] response=frame(from);
            // The UDP data plane must stay local. Do not honor any external
            // relay address even if the upstream would report success.
            if(cmd==3&&response[1]==0&&(response[3]!=1||response.length!=10||response[4]!=127||
                    ((response[8]&255)==0&&(response[9]&255)==0))){reply(out,1);return;}
            out.write(response);out.flush();if(response[1]!=0)return;
            client.setSoTimeout(300000);upstream.setSoTimeout(300000);
            final Socket remote=upstream;
            reverse=new Thread(()->pump(remote,client),"igla-socks-reverse");reverse.setDaemon(true);reverse.start();
            pump(client,remote);
            // Preserve TCP half-close; an error or stop closes both sockets.
            reverse.join();
        }catch(IOException failure){/* No alternate outbound. */}
        catch(InterruptedException stop){Thread.currentThread().interrupt();}
        finally{release(upstream);release(client);}
    }
    private static void pump(Socket src,Socket dst){
        byte[] bytes=new byte[16384];
        try{
            InputStream in=src.getInputStream();OutputStream out=dst.getOutputStream();int n;
            while((n=in.read(bytes))>=0)if(n>0){out.write(bytes,0,n);out.flush();}
            dst.shutdownOutput();
        }catch(IOException e){quiet(src);quiet(dst);}
    }
    @Override public synchronized void close(){
        if(closed)return;closed=true;
        try{listener.close();}catch(IOException ignored){}
        for(Socket socket:sockets)quiet(socket);sockets.clear();
    }
}
