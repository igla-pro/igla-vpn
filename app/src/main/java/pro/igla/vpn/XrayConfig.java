package pro.igla.vpn;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/** Only structured profile fields can enter the config. No arbitrary inbounds or routing rules. */
final class XrayConfig {
    static final int MTU = 1500;

    static final class InvalidProfile extends Exception {
        InvalidProfile(String safeReason) { super(safeReason); }
    }

    static String create(Profile profile) throws InvalidProfile {
        return create(profile, true);
    }

    static String createProbe(Profile profile) throws InvalidProfile {
        return create(profile, false);
    }

    private static String create(Profile profile, boolean tunnel) throws InvalidProfile {
        try {
            JSONObject tun = new JSONObject().put("protocol", "tun").put("tag", "tun")
                    .put("settings", new JSONObject().put("name", "xray0").put("mtu", MTU));
            JSONArray outbounds = new JSONArray().put(outbound(profile));
            JSONObject config = new JSONObject()
                    .put("log", new JSONObject().put("loglevel", "none"))
                    .put("inbounds", new JSONArray().put(tun))
                    .put("outbounds", outbounds);
            if (tunnel && "ss".equals(profile.protocol)) {
                // Some Shadowsocks servers accept TCP but do not relay UDP DNS.
                outbounds.put(new JSONObject().put("protocol", "dns").put("tag", "vpn-dns"));
                config.put("dns", new JSONObject().put("servers", new JSONArray()
                        .put("https://1.1.1.1/dns-query").put("https://1.0.0.1/dns-query")));
                config.put("routing", new JSONObject().put("rules", new JSONArray().put(
                        new JSONObject().put("type", "field").put("inboundTag", new JSONArray().put("tun"))
                                .put("ip", new JSONArray().put("1.1.1.1").put("1.0.0.1"))
                                .put("port", 53).put("outboundTag", "vpn-dns"))));
            }
            return config.toString();
        } catch (DpiOptions.RangeError field) {
            throw new InvalidProfile(field.getMessage());
        } catch (JSONException | IllegalArgumentException e) {
            // JSON/URI errors may include an entire profile, including credentials.
            throw new InvalidProfile(profile.protocol.toUpperCase(Locale.ROOT) + " · проверьте формат ссылки, Base64 и порт");
        }
    }

    static String label(Profile profile) {
        if(profile.isAwg()){AwgProfile awg=profile.awg();return "AmneziaWG  ·  "+awg.host+":"+awg.port;}
        String protocol = profile.protocol.toUpperCase(Locale.ROOT);
        try {
            URI uri = URI.create(profile.raw);
            String name = uri.getFragment();
            if (profile.protocol.equals("vmess")) {
                JSONObject vm = vmess(uri);
                if (empty(name)) name = vm.optString("ps");
                if (empty(name)) name = vm.optString("add");
            }
            if (empty(name) && uri.getPort() > 0) name = uri.getHost() + ":" + uri.getPort();
            if (!empty(name)) return protocol + "  ·  " + name.replaceAll("[\\p{Cc}\\p{Cf}]", "");
        } catch (Exception ignored) {
            // A malformed item should not hide other servers in a subscription.
        }
        return protocol;
    }

    // Display only known transport/security tokens, never credentials or arbitrary query values.
    static String connectionLabel(Profile profile) {
        if(profile.isAwg())return "AmneziaWG · UDP";
        String protocol=profile.protocol.toLowerCase(Locale.ROOT);
        String label=protocol.equals("hy2")?"Hysteria2":protocol.equals("hysteria2")?"Hysteria2":
                protocol.equals("ss")?"Shadowsocks":protocol.equals("trojan")?"Trojan":
                protocol.equals("wireguard")?"WireGuard":protocol.toUpperCase(Locale.ROOT);
        try {
            URI uri=URI.create(profile.raw);
            Map<String,String> q=query(uri);
            String transport=q.getOrDefault("type","tcp"), security=q.getOrDefault("security",protocol.equals("trojan")?"tls":"none");
            if(protocol.equals("vmess")){
                JSONObject vm=vmess(uri);
                transport=vm.optString("net","tcp");security=vm.optString("tls","none");
            }
            if(Arrays.asList("hy2","hysteria2","tuic").contains(protocol)){transport="quic";security="tls";}
            if(protocol.equals("wireguard")){transport="udp";security="none";}
            if("tls".equalsIgnoreCase(security))label+=" · TLS";
            else if("reality".equalsIgnoreCase(security))label+=" · REALITY";
            switch(transport.toLowerCase(Locale.ROOT)){
                case "tcp":case "raw":label+=" · TCP";break;
                case "ws":case "websocket":label+=" · WebSocket";break;
                case "grpc":label+=" · gRPC";break;
                case "xhttp":case "splithttp":label+=" · XHTTP";break;
                case "httpupgrade":label+=" · HTTPUpgrade";break;
                case "http":case "h2":label+=" · HTTP/2";break;
                case "quic":label+=" · QUIC";break;
                case "udp":label+=" · UDP";break;
                case "kcp":case "mkcp":label+=" · mKCP";break;
            }
            if("xtls-rprx-vision".equals(q.get("flow")))label+=" · Vision";
        }catch(Exception ignored){}
        return label;
    }

    private static boolean empty(String value) { return value == null || value.isEmpty(); }

    private static String required(String value) throws InvalidProfile {
        if (empty(value)) throw new InvalidProfile("В профиле не хватает обязательных параметров");
        return value;
    }

    private static String base64(String value) {
        return new String(Base64.getDecoder().decode(value.replace('-', '+').replace('_', '/')),
                StandardCharsets.UTF_8);
    }

    private static JSONObject vmess(URI uri) throws JSONException {
        String body = uri.getSchemeSpecificPart().substring(2).split("[?]", 2)[0];
        return new JSONObject(base64(body));
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value.replace("+", "%2B"), "UTF-8");
        } catch (java.io.UnsupportedEncodingException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private static Map<String, String> query(URI uri) {
        Map<String, String> fields = new HashMap<>();
        if (uri.getRawQuery() != null) {
            for (String part : uri.getRawQuery().split("&")) {
                String[] pair = part.split("=", 2);
                if (pair.length == 2 && !pair[1].isEmpty()) {
                    String key=decode(pair[0]);
                    fields.put(key,DpiOptions.decodeQueryValue(key,pair[1]));
                }
            }
        }
        return fields;
    }

    private static JSONObject endpoint(String host, int port) throws JSONException, InvalidProfile {
        if (port < 1 || port > 65535) throw new InvalidProfile("Некорректный порт");
        return new JSONObject().put("address", required(host).replace("[", "").replace("]", ""))
                .put("port", port);
    }

    private static JSONObject outbound(Profile profile) throws JSONException, InvalidProfile {
        URI uri = URI.create(profile.raw);
        Map<String, String> q = query(uri);
        String protocol = profile.protocol;
        JSONObject settings;
        String security = "none";
        TransportCompatibility.common(q);
        TransportCompatibility.quic(q,protocol);
        if (protocol.equals("vmess")) {
            JSONObject vm = vmess(uri);
            settings = endpoint(vm.getString("add"), vm.getInt("port"))
                    .put("id", required(vm.getString("id"))).put("security", empty(vm.optString("scy")) ? "auto" : vm.getString("scy"));
            for (String field : new String[]{"host", "path", "sni", "alpn", "fp", "type", "serviceName", "authority", "fm", "ech", "fragmentPackets", "fragmentLength", "fragmentInterval", "fragmentMaxSplit", "tlsFragment", "tlsRecordFragment", "tlsFragmentFallbackDelay", "socketTcpFastOpen","socketTcpMptcp","socketKeepAliveIdle","socketKeepAliveInterval", "noiseLength", "noiseDelay", "extra", "mode", "seed", "mtu", "tti"}) {
                if (!empty(vm.optString(field))) q.put(field, vm.getString(field));
            }
            ParameterCompatibility.importNativeVmess(vm,q,true);
            q.put("type", empty(vm.optString("net")) ? "tcp" : vm.getString("net"));
            q.put("headerType", Arrays.asList("kcp","mkcp").contains(q.get("type"))?vm.optString("type","none"):("http".equals(vm.optString("type")) ? "http" : "none"));
            if (!empty(vm.optString("tls"))) security = vm.getString("tls");
        } else {
            if (protocol.equals("ss") && uri.getUserInfo() == null) {
                String encoded = uri.getSchemeSpecificPart().substring(2).split("\\?", 2)[0];
                String decoded = base64(encoded);
                int at = decoded.lastIndexOf('@');
                if (at <= 0) throw new InvalidProfile("SS · нет адреса сервера");
                uri = URI.create("ss://" + Base64.getUrlEncoder().withoutPadding().encodeToString(
                        decoded.substring(0, at).getBytes(StandardCharsets.UTF_8)) + decoded.substring(at));
            }
            String auth = uri.getUserInfo();
            settings = endpoint(uri.getHost(), uri.getPort());
            switch (protocol) {
                case "vless":
                    settings.put("id", required(auth)).put("encryption", q.getOrDefault("encryption", "none"))
                            .put("flow", q.get("flow"));
                    if(!Arrays.asList("kcp","mkcp").contains(q.get("type")))settings.put("seed",q.get("seed"));
                    break;
                case "trojan":
                    settings.put("password", required(auth));
                    security = "tls";
                    break;
                case "ss":
                case "socks":
                    if (protocol.equals("ss")) {
                        protocol = "shadowsocks";
                        required(auth);
                    }
                    if (!empty(auth)) {
                        String[] pair = (auth.contains(":") ? auth : base64(auth)).split(":", 2);
                        if (pair.length != 2) throw new InvalidProfile("Проверьте данные авторизации");
                        if (protocol.equals("socks")) settings.put("user", pair[0]).put("pass", pair[1]);
                        else settings.put("method", pair[0]).put("password", required(pair[1]));
                    }
                    break;
                case "hy2":
                case "hysteria2":
                    TransportCompatibility.requireQuicTls(q);
                    if(q.containsKey("upmbps")||q.containsKey("downmbps")||q.containsKey("hopInterval"))
                        throw new InvalidProfile("Hysteria2: параметры скорости и port hopping требуют sing-box");
                    protocol = "hysteria";
                    settings.put("version", 2);
                    q.put("type", "hysteria");
                    q.put("auth", required(auth));
                    security = "tls";
                    break;
                case "wireguard":
                    settings = wireguard(uri, q);
                    break;
                default:
                    throw new InvalidProfile("Протокол не поддерживается");
            }
        }
        if("splithttp".equals(q.get("type")))q.put("type","xhttp");
        CapabilityRegistry.rejectPresent(q,"plugin","plugin-opts","mport","tlsFragment","tlsRecordFragment","tlsFragmentFallbackDelay");
        if(q.containsKey("extra")&&!"xhttp".equals(q.get("type")))
            throw new InvalidProfile("Параметр extra требует XHTTP");
        if(!"none".equals(q.getOrDefault("obfs","none"))&&!("hysteria".equals(protocol)&&"salamander".equals(q.get("obfs"))))
            throw new InvalidProfile("Параметр obfs не поддерживается для этого транспорта");
        TransportCompatibility.checkSecurityFields(q,q.getOrDefault("security",security),true);
        CdnTransport.apply(q,q.getOrDefault("security",security),q.getOrDefault("type","tcp"),true);
        JSONObject stream=stream(q,q.getOrDefault("security",security));
        SocketOptions.apply(stream,q,protocol,stream.optString("network"),true);
        if("wireguard".equals(protocol)&&(q.containsKey("fm")||DpiOptions.hasFragment(q)||DpiOptions.hasNoise(q)||q.containsKey("ech")))
            throw new InvalidProfile("WireGuard: параметры TLS/UDP-масок не поддерживаются");
        JSONObject result=new JSONObject().put("protocol", protocol).put("tag", "proxy").put("settings", settings)
                .put("streamSettings",stream);
        ParameterCompatibility.apply(result,q,true);
        return result;
    }

    private static JSONObject wireguard(URI uri, Map<String, String> q) throws JSONException, InvalidProfile {
        JSONObject peer = new JSONObject().put("publicKey", required(q.get("publickey")))
                .put("preSharedKey", q.get("presharedkey")).put("endpoint", uri.getHost() + ":" + uri.getPort());
        JSONObject settings = new JSONObject().put("secretKey", required(uri.getUserInfo()))
                .put("noKernelTun", true).put("peers", new JSONArray().put(peer))
                .put("address", csv(required(q.get("address"))))
                .put("mtu", Integer.parseInt(q.getOrDefault("mtu", "1420")));
        if (q.containsKey("dns")) settings.put("remoteDNS", csv(q.get("dns")));
        if (q.containsKey("reserved")) {
            JSONArray reserved = new JSONArray();
            for (String n : q.get("reserved").split(",")) reserved.put(Integer.parseInt(n));
            settings.put("reserved", reserved);
        }
        return settings;
    }

    private static JSONArray csv(String values) {
        JSONArray result = new JSONArray();
        for (String v : values.split(",")) result.put(v.trim());
        return result;
    }

    private static JSONObject stream(Map<String, String> q, String security) throws JSONException, InvalidProfile {
        String type = q.getOrDefault("type", "tcp").toLowerCase(Locale.ROOT);
        if ("websocket".equals(type)) type = "ws";
        if ("splithttp".equals(type)) type = "xhttp";
        security = security.toLowerCase(Locale.ROOT);
        JSONObject stream = new JSONObject().put("network", type).put("security", security);
        String host = q.get("host");
        String path = q.getOrDefault("path", "/");
        switch (type) {
            case "tcp":
            case "raw":
                if ("http".equals(q.get("headerType"))) {
                    JSONObject request = new JSONObject().put("path", csv(path));
                    if (!empty(host)) request.put("headers", new JSONObject().put("Host", csv(host)));
                    stream.put("tcpSettings", new JSONObject().put("header",
                            new JSONObject().put("type", "http").put("request", request)));
                } else if (!"none".equals(q.getOrDefault("headerType", "none"))) {
                    throw new InvalidProfile("Заголовок TCP не поддерживается");
                }
                break;
            case "ws":
            case "httpupgrade":
            case "xhttp":
                JSONObject options = new JSONObject().put("path", path).put("host", host);
                if (type.equals("xhttp")) {
                    String mode=q.getOrDefault("mode","auto");
                    if(!java.util.Arrays.asList("auto","packet-up","stream-up","stream-one").contains(mode))
                        throw new InvalidProfile("Режим XHTTP не поддерживается");
                    options.put("mode", q.get("mode"));
                    DpiOptions.xhttp(options,q);
                }
                stream.put(type + "Settings", options);
                break;
            case "kcp":
            case "mkcp": {
                if(!Arrays.asList("none","tls").contains(security))throw new InvalidProfile("mKCP: неподдерживаемая защита");
                JSONObject kcp=new JSONObject();
                for(String key:new String[]{"mtu","tti","uplinkCapacity","downlinkCapacity","cwndMultiplier","maxSendingWindow"}){
                    if(!q.containsKey(key))continue;
                    int value=Integer.parseInt(q.get(key));
                    int min=key.equals("mtu")?21:key.equals("tti")?10:1;
                    int max=key.equals("tti")?1000:key.equals("mtu")?1500:10000000;
                    if(value<min||value>max)throw new InvalidProfile("mKCP: неверный числовой параметр");
                    kcp.put(key,value);
                }
                stream.put("network","kcp").put("kcpSettings",kcp);
                String header=q.getOrDefault("headerType","none"), seed=q.get("seed");
                if(!"none".equals(header)&&!Arrays.asList("srtp","utp","wechat","dtls","wireguard","dns").contains(header))
                    throw new InvalidProfile("mKCP: неподдерживаемый заголовок");
                if(!"none".equals(header)){
                    JSONObject mask=new JSONObject().put("header",header);
                    if("dns".equals(header)&&q.containsKey("host"))mask.put("value",q.get("host"));
                    DpiOptions.mask(stream,"udp","mkcp-legacy",mask);
                }
                // The locked core uses explicit legacy masks rather than the obsolete KCP header/seed fields.
                if(seed!=null&&!seed.isEmpty()){
                    if(!"none".equals(header))throw new InvalidProfile("mKCP: сочетание seed и заголовка требует проверки");
                    DpiOptions.mask(stream,"udp","mkcp-legacy",new JSONObject().put("value",seed));
                }else if("none".equals(header)&&!q.containsKey("fm"))
                    DpiOptions.mask(stream,"udp","mkcp-legacy",new JSONObject());
                break;
            }
            case "grpc":
                stream.put("grpcSettings", new JSONObject().put("authority", q.getOrDefault("authority", host))
                        .put("serviceName", q.getOrDefault("serviceName", q.get("path")))
                        .put("multiMode", "multi".equals(q.get("mode"))));
                break;
            case "hysteria":
                stream.put("hysteriaSettings", new JSONObject().put("version", 2).put("auth", required(q.get("auth"))));
                break;
            default:
                throw new InvalidProfile("Транспорт не поддерживается");
        }
        if(q.containsKey("ech")&&!"tls".equals(security))throw new InvalidProfile("ECH требует TLS");
        JSONObject tls = new JSONObject().put("serverName", q.getOrDefault("sni", host));
        switch (security) {
            case "none": break;
            case "tls":
                tls.put("fingerprint", q.get("fp")).put("pinnedPeerCertSha256", q.getOrDefault("pcs", q.get("pinSHA256")))
                        .put("verifyPeerCertByName", q.get("vcn"));
                if (q.containsKey("alpn")) tls.put("alpn", csv(q.get("alpn")));
                if(q.containsKey("ech"))tls.put("echConfigList",EchOptions.xrayValue(q.get("ech"),tls.optString("serverName"),EchOptions.DEFAULT_DOH));
                stream.put("tlsSettings", tls);
                break;
            case "reality":
                stream.put("realitySettings", tls.put("fingerprint", q.getOrDefault("fp", "chrome"))
                        .put("password", required(q.get("pbk"))).put("shortId", q.get("sid"))
                        .put("spiderX", q.get("spx")).put("mldsa65Verify", q.get("pqv")));
                break;
            default:
                throw new InvalidProfile("Режим защиты не поддерживается");
        }
        if("hysteria".equals(type)&&"salamander".equals(q.get("obfs")))
            DpiOptions.mask(stream,"udp","salamander",new JSONObject().put("password",required(q.get("obfs-password"))));
        DpiOptions.applyXray(stream,q);
        return stream;
    }
}
