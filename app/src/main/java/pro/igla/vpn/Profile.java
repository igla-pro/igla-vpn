package pro.igla.vpn;

import java.net.URI;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

public final class Profile {
    private static final Set<String> SCHEMES = new HashSet<>(Arrays.asList(
            "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "socks", "socks4", "socks4a", "socks5", "http", "https", "wireguard", "tuic", "ssh", "amneziawg", "turn", "turns", "igla-relay", "dns", "dns+tcp", "doh", "dot", "doq", "doh3", "sdns"));
    public final String protocol;
    public final String raw;
    private final AwgProfile nativeAwg;
    // Profile is immutable; derived metadata is shared by storage, lists and scans.
    volatile String identityCache, nameCache, endpointCache, connectionCache;

    private Profile(String protocol, String raw) {
        this(protocol,raw,null);
    }
    private Profile(String protocol,String raw,AwgProfile nativeAwg){
        this.nativeAwg=nativeAwg;
        this.protocol = protocol;
        this.raw = raw;
    }

    static boolean isAwgQuick(String text) {
        if(text==null)return false;
        for(String row:text.split("\\r?\\n")){
            row=row.trim();
            if(row.isEmpty()||row.startsWith("#")||row.startsWith(";"))continue;
            return row.equalsIgnoreCase("[Interface]");
        }
        return false;
    }
    static Profile fromAwgQuick(String input) {
        AwgProfile parsed=AwgProfile.parse(input);
        // Keep only configuration lines, never comments which may contain unrelated secrets.
        StringBuilder normalized=new StringBuilder();
        for(String row:input.split("\\r?\\n")){
            row=row.trim();
            if(!row.isEmpty()&&!row.startsWith("#")&&!row.startsWith(";"))normalized.append(row).append('\n');
        }
        String encoded=java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
            normalized.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        return new Profile("amneziawg","amneziawg://"+encoded,parsed);
    }
    boolean isAwg(){return "amneziawg".equals(protocol);}
    AwgProfile awg(){if(nativeAwg==null)throw new IllegalArgumentException("Not an AWG profile");return nativeAwg;}
    String awgQuick(){
        if(!isAwg())throw new IllegalArgumentException("Not an AWG profile");
        return decodeAwg(raw);
    }
    private static String decodeAwg(String value){
        try {
            String body=value.substring("amneziawg://".length()).split("#",2)[0];
            if(body.length()>44000||!body.matches("[A-Za-z0-9_-]+"))throw new IllegalArgumentException();
            return java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                .decode(java.nio.ByteBuffer.wrap(java.util.Base64.getUrlDecoder().decode(body))).toString();
        }catch(Exception invalid){throw new IllegalArgumentException("AmneziaWG: неверный формат профиля");}
    }
    public static Profile parse(String input) {
        String value = input.trim();
        if(NodeType.isDoh(value))value="doh"+value.substring(5);
        if(value.matches("(?i)^turns?:[^/].*")){int colon=value.indexOf(':');value=value.substring(0,colon+1)+"//"+value.substring(colon+1);}
        if(value.matches("(?i)^(udp|tcp|tls|quic)://.*")){
            int colon=value.indexOf(':');String scheme=value.substring(0,colon).toLowerCase(java.util.Locale.ROOT);
            value=("udp".equals(scheme)?"dns":"tcp".equals(scheme)?"dns+tcp":"tls".equals(scheme)?"dot":"doq")+value.substring(colon);
        }
        int start = value.indexOf("://");
        if (start < 1 || !SCHEMES.contains(value.substring(0, start).toLowerCase(java.util.Locale.ROOT)) || value.length() <= start + 3)
            throw new IllegalArgumentException("Unsupported or empty profile");
        String scheme = value.substring(0, start).toLowerCase(java.util.Locale.ROOT);
        if("socks5".equals(scheme))scheme="socks";
        value = scheme + value.substring(start);
        if("amneziawg".equals(scheme))return fromAwgQuick(decodeAwg(value));
        // Providers often append an unescaped human-readable name, including punctuation.
        int hash = value.indexOf('#');
        if (hash >= 0) {
            try {
                String name = new URI(null, null, value.substring(hash + 1)).getRawFragment();
                value = value.substring(0, hash + 1) + name.replaceAll("%25([0-9a-fA-F]{2})", "%$1");
            } catch (java.net.URISyntaxException e) {
                throw new IllegalArgumentException("Invalid profile name");
            }
        }
        if (scheme.equals("ss")) {
            // Standard Base64 and SS-2022 userinfo can contain literal '/' and '+'.
            int at = value.split("[?#]", 2)[0].lastIndexOf('@');
            if (at > 5) value = "ss://" + value.substring(5, at)
                    .replace("/", "%2F").replace("@", "%40") + value.substring(at);
        }
        URI uri = URI.create(value);
        if("igla-relay".equals(scheme)){RelayNode.decode(value);return new Profile(scheme,value);}
        if("turn".equals(scheme)||"turns".equals(scheme)){
            if(uri.getHost()==null||uri.getPort()==0||uri.getPort()>65535||(uri.getPath()!=null&&!uri.getPath().isEmpty()&&!"/".equals(uri.getPath())))
                throw new IllegalArgumentException("TURN: укажите сервер; для собственного UDP relay используйте форму");
            String query=uri.getQuery();
            if(query!=null&&!query.matches("(?:transport=(?:tcp|udp)|mode=(?:tcp|auto))"))
                throw new IllegalArgumentException("TURN: неизвестный режим");
            return new Profile(scheme,value);
        }
        if(NodeType.of(scheme)==NodeType.DNS){
            if("sdns".equals(scheme)){
                String stamp=value.substring(7).split("#",2)[0];
                if(!stamp.matches("[A-Za-z0-9_-]{4,4096}")||java.util.Base64.getUrlDecoder().decode(stamp).length<3)throw new IllegalArgumentException("Invalid DNS stamp");
            }else if(uri.getHost()==null||uri.getUserInfo()!=null||uri.getPort()==0||uri.getPort()>65535)
                throw new IllegalArgumentException("Invalid DNS endpoint");
            return new Profile(scheme,value);
        }
        if (!scheme.equals("vmess") && !scheme.equals("ss")
                && (uri.getHost() == null || uri.getPort() < 1 || uri.getPort() > 65535))
            throw new IllegalArgumentException("Invalid endpoint");
        if(("http".equals(scheme)||"https".equals(scheme))&&
            ((uri.getRawPath()!=null&&!uri.getRawPath().isEmpty())||uri.getRawQuery()!=null))
            throw new IllegalArgumentException("HTTP proxy requires an explicit endpoint without path or query");
        return new Profile(scheme, value);
    }
}
