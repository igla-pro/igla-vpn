package pro.igla.vpn;
import java.net.InetAddress;
import java.net.Inet4Address;
import java.net.URI;
final class TurnRelayEndpoint {
    final String server,peer,username,password;
    private TurnRelayEndpoint(String s,String p,String u,String k){server=s;peer=p;username=u;password=k;}
    static TurnRelayEndpoint parse(String input){
        try{
            URI u=new URI(input.trim());
            if(!"turn".equals(u.getScheme())||u.getQuery()!=null||u.getFragment()!=null||u.getPort()<1||u.getPort()>65535)throw new IllegalArgumentException();
            String server=ipv4(u.getHost())+":"+u.getPort();
            String path=u.getPath();
            if(path==null||!path.matches("/[0-9.]+:[1-9][0-9]{0,4}"))throw new IllegalArgumentException();
            String[] peer=path.substring(1).split(":");int port=Integer.parseInt(peer[1]);
            if(port>65535)throw new IllegalArgumentException();
            String userInfo=u.getUserInfo();int split=userInfo==null?-1:userInfo.indexOf(':');
            if(split<1)throw new IllegalArgumentException();
            String user=userInfo.substring(0,split),pass=userInfo.substring(split+1);
            if(!user.matches("[!-~]{1,128}")||!pass.matches("[!-~]{1,128}"))throw new IllegalArgumentException();
            return new TurnRelayEndpoint(server,ipv4(peer[0])+":"+port,user,pass);
        }catch(Exception invalid){throw new IllegalArgumentException("TURN: укажите учётные данные, публичные IPv4 и порты сервера и relay");}
    }
    private static String ipv4(String ip)throws Exception{
        if(ip==null||!ip.matches("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}"))throw new IllegalArgumentException();
        InetAddress a=InetAddress.getByName(ip);
        if(!(a instanceof Inet4Address)||!Subscription.publicAddress(a))throw new IllegalArgumentException();
        return a.getHostAddress();
    }
}
