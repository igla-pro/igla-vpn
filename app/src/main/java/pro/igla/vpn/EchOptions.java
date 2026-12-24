package pro.igla.vpn;

import org.json.*;

/** ECH is opt-in; TLS certificate verification and imported transport are unchanged. */
final class EchOptions {
    enum Mode { PROFILE, OFF, AUTO, STATIC }
    static final String DEFAULT_DOH = DnsSettings.DEFAULT_VPN_DNS;
    private static final String BOOTSTRAP = "ech-bootstrap";
    private EchOptions() {}

    static boolean automatic(String value) { return "auto".equalsIgnoreCase(value); }

    static String resolver(String value) {
        DnsSettings.Endpoint ep = new DnsSettings.Endpoint(value);
        if (!"https".equals(ep.type))
            throw new IllegalArgumentException("ECH: требуется HTTPS DNS (DoH)");
        return ep.address();
    }

    static void requireDomain(String name) throws XrayConfig.InvalidProfile {
        if (name == null || !name.contains(".") || name.contains(":") ||
                name.matches("[0-9.]+") || !name.matches("(?i)[a-z0-9.-]+"))
            throw new XrayConfig.InvalidProfile("Auto ECH: требуется доменное имя SNI");
    }

    static String xrayValue(String value, String name, String doh) throws XrayConfig.InvalidProfile {
        if (!automatic(value)) return DpiOptions.ech(value);
        requireDomain(name);
        return resolver(doh);
    }

    static JSONObject singValue(String value) throws JSONException, XrayConfig.InvalidProfile {
        JSONObject ech = new JSONObject().put("enabled", true);
        if (!automatic(value)) ech.put("config", new JSONArray().put(DpiOptions.echPem(value)));
        return ech;
    }

    static void singBootstrap(JSONObject root, JSONObject proxy, String doh)
            throws JSONException, XrayConfig.InvalidProfile {
        JSONObject tls = proxy.getJSONObject("tls");
        String name = tls.optString("server_name", proxy.optString("server"));
        if (name.isEmpty()) name = proxy.optString("server");
        requireDomain(name);
        DnsSettings.Endpoint ep = new DnsSettings.Endpoint(resolver(doh));
        JSONArray previous = root.getJSONObject("dns").getJSONArray("servers");
        JSONArray servers = new JSONArray();
        for (int i = 0; i < previous.length(); i++) {
            JSONObject server = previous.getJSONObject(i);
            if (!BOOTSTRAP.equals(server.optString("tag"))) servers.put(server);
        }
        servers.put(new JSONObject().put("type", "https").put("tag", BOOTSTRAP)
                .put("server", ep.host).put("server_port", ep.port).put("path", ep.path));
        root.getJSONObject("dns").put("servers", servers);
        proxy.put("domain_resolver", BOOTSTRAP);
    }

    static String apply(String base, boolean xray, Mode mode, String doh)
            throws JSONException, XrayConfig.InvalidProfile {
        if (mode == Mode.PROFILE) return base;
        JSONObject root = new JSONObject(base);
        JSONArray out = root.getJSONArray("outbounds");
        for (int i = 0; i < out.length(); i++) {
            JSONObject proxy = out.getJSONObject(i);
            if (!"proxy".equals(proxy.optString("tag"))) continue;
            JSONObject stream = proxy.optJSONObject("streamSettings");
            JSONObject tls = xray
                ? (stream != null && "tls".equals(stream.optString("security")) ? stream.optJSONObject("tlsSettings") : null)
                : proxy.optJSONObject("tls");
            if (tls == null || (!xray && (!tls.optBoolean("enabled") || tls.has("reality")))) {
                if (mode == Mode.STATIC) throw new XrayConfig.InvalidProfile("ECH: статический режим требует TLS");
                return base;
            }
            if (mode == Mode.OFF) {
                if (xray) tls.remove("echConfigList");
                else {
                    tls.remove("ech");
                    if (BOOTSTRAP.equals(proxy.optString("domain_resolver"))) {
                        JSONArray previous = root.getJSONObject("dns").getJSONArray("servers");
                        JSONArray servers = new JSONArray();
                        boolean ordinaryBootstrap = false;
                        for (int j = 0; j < previous.length(); j++) {
                            JSONObject server = previous.getJSONObject(j);
                            if ("bootstrap".equals(server.optString("tag"))) ordinaryBootstrap = true;
                            if (!BOOTSTRAP.equals(server.optString("tag"))) servers.put(server);
                        }
                        root.getJSONObject("dns").put("servers", servers);
                        if (ordinaryBootstrap) proxy.put("domain_resolver", "bootstrap");
                        else proxy.remove("domain_resolver");
                    }
                }
            } else if (mode == Mode.AUTO) {
                if (xray) tls.put("echConfigList", xrayValue("auto", tls.optString("serverName"), doh));
                else {
                    tls.put("ech", singValue("auto"));
                    singBootstrap(root, proxy, doh);
                }
            } else {
                if (xray) {
                    if (!tls.has("echConfigList") || tls.optString("echConfigList").contains("://"))
                        throw new XrayConfig.InvalidProfile("ECH: у сервера нет статического ECHConfigList");
                    DpiOptions.ech(tls.getString("echConfigList"));
                } else {
                    JSONObject ech = tls.optJSONObject("ech");
                    JSONArray configs = ech == null ? null : ech.optJSONArray("config");
                    if (configs == null || configs.length() == 0)
                        throw new XrayConfig.InvalidProfile("ECH: у сервера нет статического ECHConfigList");
                }
            }
            return root.toString();
        }
        if (mode == Mode.STATIC) throw new XrayConfig.InvalidProfile("ECH: нет TLS-прокси");
        return base;
    }
}
