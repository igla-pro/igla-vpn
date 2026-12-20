package pro.igla.vpn;

import java.net.*;
import java.util.*;

/** Strict single-peer full-tunnel AWG-quick subset; no scripts, external files or split routing. */
final class AwgProfile {
    static final class Address {
        final InetAddress ip;final int prefix;
        Address(InetAddress ip,int prefix){this.ip=ip;this.prefix=prefix;}
    }
    final List<Address> addresses;
    final List<InetAddress> dns;
    final boolean ipv4,ipv6;
    final int mtu,port;
    final String host;
    private final String interfaceUapi,peerUapi;
    private AwgProfile(List<Address> addresses,List<InetAddress> dns,boolean ipv4,boolean ipv6,
                       int mtu,String host,int port,String interfaceUapi,String peerUapi){
        this.addresses=Collections.unmodifiableList(addresses);this.dns=Collections.unmodifiableList(dns);
        this.ipv4=ipv4;this.ipv6=ipv6;this.mtu=mtu;this.host=host;this.port=port;
        this.interfaceUapi=interfaceUapi;this.peerUapi=peerUapi;
    }
    private static IllegalArgumentException invalid(String field){return new IllegalArgumentException("AmneziaWG: проверьте "+field);}
    private static String required(Map<String,String> fields,String name){
        String value=fields.get(name);if(value==null||value.isEmpty())throw invalid(name);return value;
    }
    private static int number(String value,int min,int max,String field){
        try{if(!value.matches("[0-9]+"))throw invalid(field);int n=Integer.parseInt(value);if(n<min||n>max)throw invalid(field);return n;}
        catch(NumberFormatException e){throw invalid(field);}
    }
    private static String key(String value,String field){
        try{
            byte[] b=Base64.getDecoder().decode(value);
            if(b.length!=32)throw invalid(field);
            boolean nonzero=false;for(byte v:b)nonzero|=v!=0;if(!nonzero)throw invalid(field);
            StringBuilder hex=new StringBuilder(64);
            for(byte v:b)hex.append(String.format(Locale.ROOT,"%02x",v&255));Arrays.fill(b,(byte)0);
            return hex.toString();
        }catch(IllegalArgumentException e){throw invalid(field);}
    }
    private static InetAddress numeric(String value,String field){
        try{
            if(value.indexOf(':')>=0){
                if(!value.matches("[0-9a-fA-F:.]+"))throw invalid(field);
                InetAddress address=InetAddress.getByName(value);
                if(!(address instanceof Inet6Address))throw invalid(field);return address;
            }
            String[] parts=value.split("\\.",-1);if(parts.length!=4)throw invalid(field);
            byte[] b=new byte[4];for(int i=0;i<4;i++)b[i]=(byte)number(parts[i],0,255,field);
            return InetAddress.getByAddress(b);
        }catch(UnknownHostException e){throw invalid(field);}
    }
    private static Address cidr(String value,String field){
        String[] p=value.trim().split("/",-1);if(p.length!=2)throw invalid(field);
        InetAddress a=numeric(p[0],field);return new Address(a,number(p[1],0,a.getAddress().length*8,field));
    }
    private static void line(StringBuilder b,String k,String v){b.append(k).append('=').append(v).append('\n');}
    static AwgProfile parse(String raw){
        if(raw==null||raw.length()>32768)throw invalid("размер профиля");
        Map<String,String> iface=new LinkedHashMap<>(),peer=new LinkedHashMap<>(),current=null;
        boolean sawInterface=false,sawPeer=false;
        for(String original:raw.split("\\r?\\n",-1)){
            String value=original.trim();
            if(value.isEmpty()||value.startsWith("#")||value.startsWith(";"))continue;
            if(value.equalsIgnoreCase("[Interface]")&&!sawInterface&&!sawPeer){sawInterface=true;current=iface;continue;}
            if(value.equalsIgnoreCase("[Peer]")&&sawInterface&&!sawPeer){sawPeer=true;current=peer;continue;}
            int sep=value.indexOf('=');
            if(current==null||sep<=0||value.indexOf('\r')>=0||value.indexOf('\0')>=0)throw invalid("структуру секций");
            String name=value.substring(0,sep).trim().toLowerCase(Locale.ROOT);
            value=value.substring(sep+1).trim();
            if(!name.matches("[a-z][a-z0-9]*")||value.isEmpty()||value.length()>4096||current.put(name,value)!=null)
                throw invalid("поле или повтор параметра");
            for(int n=0;n<value.length();n++)if(Character.isISOControl(value.charAt(n)))throw invalid("символы параметра");
        }
        if(!sawInterface||!sawPeer)throw invalid("секцию Interface / Peer");
        Set<String> ifaceFields=new HashSet<>(Arrays.asList("privatekey","address","dns","mtu","listenport","jc","jmin","jmax","s1","s2","s3","s4","h1","h2","h3","h4","i1","i2","i3","i4","i5","headerprotectionkey","contentpaddingaddition","rekeyaftertime","rekeytimeout","rejectaftertime","keepalivetimeout","maxhandshakeattempts","randomtrailers","disablecookies"));
        Set<String> peerFields=new HashSet<>(Arrays.asList("publickey","presharedkey","endpoint","allowedips","persistentkeepalive"));
        if(!ifaceFields.containsAll(iface.keySet())||!peerFields.containsAll(peer.keySet()))throw invalid("неподдерживаемое поле (скрипты и split routing запрещены)");
        boolean v4=false,v6=false;
        for(String item:required(peer,"allowedips").split(",")){
            Address route=cidr(item,"AllowedIPs");
            if(route.prefix!=0||!route.ip.isAnyLocalAddress())throw invalid("AllowedIPs: только полные маршруты 0.0.0.0/0, ::/0");
            if(route.ip instanceof Inet4Address)v4=true;else v6=true;
        }
        List<Address> addresses=new ArrayList<>();boolean a4=false,a6=false;
        for(String item:required(iface,"address").split(",")){
            Address a=cidr(item,"Address");
            if(a.prefix==0||a.ip.isAnyLocalAddress()||a.ip.isLoopbackAddress()||a.ip.isMulticastAddress())throw invalid("Address");
            addresses.add(a);if(a.ip instanceof Inet4Address)a4=true;else a6=true;
        }
        if(addresses.size()>8||a4!=v4||a6!=v6||(!v4&&!v6))throw invalid("Address и AllowedIPs должны совпадать по семействам");
        List<InetAddress> dns=new ArrayList<>();
        for(String item:required(iface,"dns").split(",")){
            InetAddress a=numeric(item.trim(),"DNS");
            if(a.isAnyLocalAddress()||a.isLoopbackAddress()||a.isMulticastAddress()||(a instanceof Inet4Address?!v4:!v6))throw invalid("DNS");
            dns.add(a);
        }
        if(dns.size()>4)throw invalid("DNS");
        int mtu=number(iface.getOrDefault("mtu","1280"),1280,1500,"MTU");
        String host;int port;
        try{
            URI u=URI.create("udp://"+required(peer,"endpoint"));
            host=u.getHost();port=u.getPort();
            if(host==null||port<1||port>65535||u.getUserInfo()!=null||u.getRawQuery()!=null||u.getRawFragment()!=null||!u.getRawPath().isEmpty())throw invalid("Endpoint");
            host=host.replace("[","").replace("]","");
            if(host.indexOf('%')>=0)throw invalid("Endpoint");
        }catch(IllegalArgumentException e){throw invalid("Endpoint");}
        StringBuilder i=new StringBuilder(),p=new StringBuilder();
        line(i,"private_key",key(required(iface,"privatekey"),"PrivateKey"));
        if(iface.containsKey("listenport"))line(i,"listen_port",Integer.toString(number(iface.get("listenport"),0,65535,"ListenPort")));
        for(String f:Arrays.asList("jc","jmin","jmax","s1","s2","s3","s4")){
            if(iface.containsKey(f))line(i,f,Integer.toString(number(iface.get(f),0,f.equals("jc")?128:4096,f)));
        }
        if(iface.containsKey("jmin")&&iface.containsKey("jmax")&&Integer.parseInt(iface.get("jmin"))>Integer.parseInt(iface.get("jmax")))throw invalid("Jmin/Jmax");
        for(String f:Arrays.asList("h1","h2","h3","h4")){
            if(!iface.containsKey(f))continue;
            String value=iface.get(f);String[] range=value.split("-", -1);
            if(range.length>2)throw invalid(f);
            long previous=-1;
            for(String n:range){try{
                if(!n.matches("[0-9]{1,10}"))throw invalid(f);
                long x=Long.parseLong(n);if(x>4294967295L||x<previous)throw invalid(f);previous=x;
            }catch(NumberFormatException e){throw invalid(f);}}
            line(i,f,value);
        }
        for(String f:Arrays.asList("i1","i2","i3","i4","i5"))if(iface.containsKey(f))line(i,f,iface.get(f));
        if(iface.containsKey("headerprotectionkey"))line(i,"header_protection_key",key(iface.get("headerprotectionkey"),"HeaderProtectionKey"));
        String[][] advanced={{"contentpaddingaddition","content_padding_addition"},{"rekeyaftertime","rekey_after_time"},{"rekeytimeout","rekey_timeout"},{"rejectaftertime","reject_after_time"},{"keepalivetimeout","keepalive_timeout"},{"maxhandshakeattempts","max_handshake_attempts"}};
        for(String[] a:advanced)if(iface.containsKey(a[0]))line(i,a[1],iface.get(a[0]));
        for(String f:Arrays.asList("randomtrailers","disablecookies"))if(iface.containsKey(f)){
            String value=iface.get(f).toLowerCase(Locale.ROOT);boolean on=Arrays.asList("on","true","1","yes","t").contains(value);
            if(!on&&!Arrays.asList("off","false","0","no","f").contains(value))throw invalid(f);
            line(i,f.equals("randomtrailers")?"random_trailers":"disable_cookies",on?"1":"0");
        }
        line(i,"replace_peers","true");
        line(p,"public_key",key(required(peer,"publickey"),"PublicKey"));
        if(peer.containsKey("presharedkey"))line(p,"preshared_key",key(peer.get("presharedkey"),"PresharedKey"));
        if(v4)line(p,"allowed_ip","0.0.0.0/0");
        if(v6)line(p,"allowed_ip","::/0");
        if(peer.containsKey("persistentkeepalive"))line(p,"persistent_keepalive_interval",Integer.toString(number(peer.get("persistentkeepalive"),0,65535,"PersistentKeepalive")));
        return new AwgProfile(addresses,dns,v4,v6,mtu,host,port,i.toString(),p.toString());
    }
    String uapi(InetAddress resolved){
        String endpoint=resolved.getHostAddress();
        if(resolved instanceof Inet6Address)endpoint="["+endpoint+"]";
        return interfaceUapi+peerUapi+"endpoint="+endpoint+":"+port+"\n";
    }
}
