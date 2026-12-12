package pro.igla.vpn;
import java.net.URI;
import java.util.Set;
import java.util.HashSet;
import java.util.Arrays;
public final class Profile {
 private static final Set<String> SCHEMES = new HashSet<>(Arrays.asList("vless","vmess","trojan","ss","hysteria2","hy2","socks","wireguard"));
 public final String protocol;
 public final String raw;
 private Profile(String protocol,String raw){this.protocol=protocol;this.raw=raw;}
 public static Profile parse(String input){
 String value=input.trim();
 URI uri=URI.create(value);
 String scheme=uri.getScheme();
 if(!SCHEMES.contains(scheme)||!value.startsWith(scheme+"://")||value.length()<=scheme.length()+3) throw new IllegalArgumentException("Unsupported or empty profile");
 if(Arrays.asList("vless","trojan","hysteria2","hy2","socks").contains(scheme) && (uri.getHost()==null||uri.getPort()<1||uri.getPort()>65535)) throw new IllegalArgumentException("Invalid endpoint");
 return new Profile(scheme,value);
 }
}