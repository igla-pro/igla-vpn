package pro.igla.vpn;
import java.net.InetAddress;
import java.net.Inet4Address;
import java.net.URI;
final class TurnRelayEndpoint {
    final String server,peer,username,password,mode,draftPeer,draftKey;
    final boolean draftUdp;
    static final String AUTO="auto", TCP="tcp", UDP="udp";
    boolean standard(){return !UDP.equals(mode);}
    boolean custom(){return !TCP.equals(mode)&&!peer.isEmpty();}
    private TurnRelayEndpoint(String s,String p,String u,String k,String m,String dp,String dk,boolean du){server=s;peer=p;username=u;password=k;mode=m;draftPeer=dp;draftKey=dk;draftUdp=du;}
    static String draftQuery(String mode,String peer,String key,boolean udp){
        if((!TCP.equals(mode)||peer.isEmpty())&&key.isEmpty()&&(!udp||UDP.equals(mode)))return "mode="+mode;
        if(peer.length()>256||key.length()>256)throw new IllegalArgumentException("TURN: слишком длинные параметры");
        String data=peer+"\n"+key;
        return "mode="+mode+"&draft="+java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(data.getBytes(java.nio.charset.StandardCharsets.UTF_8))+"&udpDraft="+(udp?"1":"0");
    }
    static TurnRelayEndpoint parse(String input){
        try{
            URI u=new URI(input.trim());
            if(!"turn".equals(u.getScheme())||u.getFragment()!=null||u.getPort()<1||u.getPort()>65535)throw new IllegalArgumentException();
            String server=ipv4(u.getHost())+":"+u.getPort();
            String path=u.getPath();
            String peer="";
            if(path!=null&&!path.isEmpty()&&!"/".equals(path)){
                if(!path.matches("/[0-9.]+:[1-9][0-9]{0,4}"))throw new IllegalArgumentException();
                String[] parts=path.substring(1).split(":");int port=Integer.parseInt(parts[1]);
                if(port>65535)throw new IllegalArgumentException();
                peer=ipv4(parts[0])+":"+port;
            }
            String query=u.getQuery();String draftPeer=peer,draftKey="";boolean draftUdp=false;
            if(query!=null&&query.contains("&draft=")){
                String[] parts=query.split("&",-1);
                if(parts.length!=3||!parts[1].startsWith("draft=")||!parts[2].matches("udpDraft=[01]")||parts[1].length()>1500)throw new IllegalArgumentException();
                String[] draft=new String(java.util.Base64.getUrlDecoder().decode(parts[1].substring(6)),java.nio.charset.StandardCharsets.UTF_8).split("\\n",-1);
                if(draft.length!=2||draft[0].length()>256||draft[1].length()>256)throw new IllegalArgumentException();
                draftPeer=draft[0];draftKey=draft[1];draftUdp=parts[2].endsWith("1");query=parts[0];
            }
            String mode=query==null?(peer.isEmpty()?AUTO:UDP):query.equals("mode=auto")?AUTO:query.equals("mode=tcp")?TCP:query.equals("mode=udp")?UDP:"";
            if(mode.isEmpty()||UDP.equals(mode)&&peer.isEmpty())throw new IllegalArgumentException();
            if(TCP.equals(mode))peer="";
            String userInfo=u.getUserInfo();int split=userInfo==null?-1:userInfo.indexOf(':');
            if(split<1)throw new IllegalArgumentException();
            String user=userInfo.substring(0,split),pass=userInfo.substring(split+1);
            if(!user.matches("[!-~]{1,128}")||!pass.matches("[!-~]{1,128}"))throw new IllegalArgumentException();
            return new TurnRelayEndpoint(server,peer,user,pass,mode,draftPeer,draftKey,draftUdp);
        }catch(Exception invalid){throw new IllegalArgumentException("TURN: проверьте режим, учётные данные и публичные IPv4:порт");}
    }
    private static String ipv4(String ip)throws Exception{
        if(ip==null||!ip.matches("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}"))throw new IllegalArgumentException();
        InetAddress a=InetAddress.getByName(ip);
        if(!(a instanceof Inet4Address)||!Subscription.publicAddress(a))throw new IllegalArgumentException();
        return a.getHostAddress();
    }
}
