# igLA fixed-target TCP relay (source, QA NOT RUN)

Two authenticated carriers for one fixed TCP upstream:
- HTTPS POST to /v1/relay (HTTP backend behind an operator-controlled HTTPS reverse proxy);
- DNS TXT through the ordinary network's recursive resolver to a delegated authoritative zone.

This is a TCP byte-stream tunnel, not a DNS resolver, IP tunnel, UDP relay or general-purpose HTTP proxy.
The Android subscription client carries the original TLS stream; it checks the origin certificate and hostname.
The relay is configured for a single public origin host:443; it cannot be directed to arbitrary destinations.
Frames are HMAC-SHA256 authenticated (128-bit tag), sequenced and retry-idempotent. HMAC itself does not encrypt
TCP payloads; the inner HTTPS session supplies confidentiality and origin authentication for subscriptions.
DNS exposes the relay zone, packet lengths, session identifiers and timing. Do not use it for plaintext sensitive streams.
No third-party API, domain or service is assumed to work or to permit this traffic.

## Configure your own server

Go 1.20+ standard library; no dependencies. Build and deploy on your own host:

    go build -o igla-relay main.go

Generate a unique 32-byte secret (64 hex characters), keep it out of source control/logs, and supply it through
the IGLA_RELAY_KEY environment variable using your service manager's protected environment configuration.
Run one instance per fixed upstream (subscription origin), for example:

    ./igla-relay -target subscriptions.example.org:443 -http 127.0.0.1:8080 -dns :53 -zone tunnel.example.org -ns ns.example.org

Replace all example names. DNS requires control of the parent zone: delegate tunnel.example.org via NS to
ns.example.org, point that nameserver hostname at your server, allow inbound UDP 53. The Go server is authoritative
only for this zone; no recursion. An existing authoritative server must delegate the zone rather than conflict with
its listener. DNS over TCP/DoH/DoT and private DNS compatibility are not implemented by this carrier.
For HTTPS API configure your own TLS reverse proxy with a valid certificate, forwarding only POST /v1/relay to the
loopback HTTP service. Keep the HTTP backend private; do not expose it publicly. Disable request/response body logs
and caching. Configure connection and rate limits. Do not expose a general proxy or reuse one key across operators.
The server binds only the configured fixed public TCP target, rejects private/special addresses, bounds session count,
frame sizes and lifetimes. Idle connections are closed; expired sessions are removed. A lost response can be retried
with the same authenticated frame. Restart loses in-flight sessions.

In igLA: Settings → Subscriptions → loading method → DNS tunnel or HTTPS API relay. Enter delegated DNS zone or
HTTPS endpoint (https://relay.example.org/v1/relay), exact subscription origin domain and the same key. Both configurations
are independently stored in Android Keystore-encrypted preferences. The origin subscription URL is imported normally.
The client requires an ordinary network and refuses direct fallback / cross-origin redirects. Background refresh follows
the existing schedule and time budget. DNS uses only the first ordinary-network resolver over UDP 53, has small chunks and
high latency; intended for small subscriptions, not bulk download or streaming. API transport is faster but provider limits,
reachability, and acceptable-use terms vary. A reachable relay does not guarantee bypass of any particular network restriction.

## Status and QA

Protocol and Android subscription integration are implemented in source, not built or tested.
Before release: Go build, Android compilation, HTTPS and DNS interop including recursive QNAME minimization,
HMAC tamper/replay, response retries, cancellation, TLS certificate rejection, network changes, scheduled refresh,
large/slow subscription failure and absence of direct fallback. VPN/TUN and whitelist transport integration are not yet
part of this stage. ICMP and TURN/WebRTC are not implemented.
