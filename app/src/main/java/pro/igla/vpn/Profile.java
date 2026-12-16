package pro.igla.vpn;

import java.net.URI;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

public final class Profile {
    private static final Set<String> SCHEMES = new HashSet<>(Arrays.asList(
            "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "socks", "wireguard", "tuic", "ssh"));
    public final String protocol;
    public final String raw;

    private Profile(String protocol, String raw) {
        this.protocol = protocol;
        this.raw = raw;
    }

    public static Profile parse(String input) {
        String value = input.trim();
        int start = value.indexOf("://");
        if (start < 1 || !SCHEMES.contains(value.substring(0, start).toLowerCase(java.util.Locale.ROOT)) || value.length() <= start + 3)
            throw new IllegalArgumentException("Unsupported or empty profile");
        String scheme = value.substring(0, start).toLowerCase(java.util.Locale.ROOT);
        value = scheme + value.substring(start);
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
        if (!scheme.equals("vmess") && !scheme.equals("ss")
                && (uri.getHost() == null || uri.getPort() < 1 || uri.getPort() > 65535))
            throw new IllegalArgumentException("Invalid endpoint");
        return new Profile(scheme, value);
    }
}
