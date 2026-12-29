# igLA fixed-target TCP relay (source, QA NOT RUN)

Two authenticated carriers for one fixed TCP upstream:
- HTTPS POST to /v1/relay (HTTP backend behind an operator-controlled HTTPS reverse proxy);
- DNS TXT through the ordinary network's recursive resolver to a delegated authoritative zone.

This is a TCP byte-stream tunnel, not a DNS resolver, IP tunnel, UDP relay or general-purpose HTTP proxy.
The Android subscription client carries the original TLS stream; it checks the origin certificate and hostname.
The relay is configured for a single public host:port; it cannot be directed to arbitrary destinations. Subscriptions use port 443.
Frames are HMAC-SHA256 authenticated (128-bit tag), sequenced and retry-idempotent. HMAC itself does not encrypt
TCP payloads; the inner HTTPS session supplies confidentiality and origin authentication for subscriptions.
DNS exposes the relay zone, packet lengths, session identifiers and timing. Do not use it for plaintext sensitive streams.
No third-party API, domain or service is assumed to work or to permit this traffic.

## Configure your own server

Go 1.20+ standard library; no dependencies. Build and deploy on your own host:

    go build -o igla-relay main.go

Generate a unique 32-byte secret (64 hex characters), keep it out of source control/logs, and supply it through
the IGLA_RELAY_KEY environment variable using your service manager's protected environment configuration.
Run one instance per fixed upstream (subscription origin or VPN endpoint), for example:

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

Protocol, Android subscription integration and experimental ordinary VPN ingress are implemented in source, not built or tested.
Before release: Go build, Android compilation, HTTPS and DNS interop including recursive QNAME minimization,
HMAC tamper/replay, response retries, cancellation, TLS certificate rejection, network changes, scheduled refresh,
large/slow subscription failure and absence of direct fallback. For ordinary VPN, choose the relay in the transport preset. The destination host and port are taken from the selected VPN profile, not entered in the relay form. All carriers use the authenticated v2 local-proxy protocol for automatic VPN destinations. Configure the operator-owned relay with `-local-proxy` and the required TCP ports (`-ports`); UDP ingress (HTTPS API / ICMP only) additionally requires authorized UDP ports (`-udp-ports`). Existing saved v1 TCP configurations can fall back only to their exact previously stored host/port if v2 is unavailable. The subscriptions transport remains fixed-target v1. The relay uses
a temporary authenticated loopback SOCKS5 TCP ingress through the existing Xray/sing-box chain compiler, with
protected ordinary-network sockets. Ordinary VPN requires GLOBAL routing with verified inner TLS or REALITY, a compatible TCP
outbound and no other input chain/combined ByeDPI. Whitelist remote exit also supports existing rule routing, with its own setting. Incompatible profiles fail rather than silently use direct TCP.
The direct preliminary TCP-latency probe is skipped for relay connection attempts; bulk independent profile scan
still uses its existing settings and is not a relay test. Up to 12 local concurrent TCP streams, bounded server
sessions; DNS is very low throughput and may fail existing VPN handshake/preflight deadlines. This carries VPN
protocol bytes, not raw UDP; inner UDP behavior depends on the existing VPN protocol and has not been tested.
Separate VPN, whitelist remote-exit and subscription configurations. In Settings → White lists, choose VPN-server exit and
configure the independent ingress relay. Only VPN-assigned traffic uses this relay; existing Direct, ByeDPI and Block
routes retain their semantics. This includes rule routing with a remote VPN exit, not the local-only whitelist exit.
Standalone ByeDPI does not use the ingress relay. A general-purpose Direct tunnel, generic vendor APIs /
serverless relays, ICMP and TURN/WebRTC remain unimplemented.
VPN QA additionally needs actual preflight and Android TUN traffic on both engines, cancellation/recovery,
DNS and HTTPS API transport, selected profile destination changes, denied ports/private targets, legacy fixed-target mismatch rejection, no direct TCP fallback, and routing-mode conflicts.

## Local white-list exit (protocol v2; source, NOT RUN)
The local white-list mode can assign TCP traffic from existing VPN/PROXY rules to the relay without a remote VPN server. Direct, ByeDPI and Block retain their routing behavior; UDP assigned to VPN/PROXY remains blocked by default; optional HTTPS API UDP is described below. Existing local DNS policy is not replaced by the carrier. This is a stream/datagram proxy, not a raw IP tunnel. 
Run a **separate** operator-owned relay instance with `-local-proxy` instead of `-target`, for example `./igla-relay -local-proxy -ports 80,443 -http 127.0.0.1:8080` behind the configured TLS proxy. For DNS, use the same authoritative DNS listener and delegation options above. Configure a distinct 32-byte key. The default permitted destination ports are 80 and 443; destinations are resolved on the relay and private/special addresses are rejected before dialing. Only authenticated v2 requests are accepted on the local-proxy instance. The fixed-target v1 instance cannot accept v2 and vice versa.
In igLA, choose the relay in the transport preset and enter its endpoint and key. No VPN profile/address/port is required for noVPN. The shared VPN/noVPN relay uses the same credentials; subscription transport settings remain independent. V2 encrypts each frame (including destination) using AES-256-GCM with random nonce and direction-separated HMAC-derived keys; authenticated headers carry session/sequence. It probes the authenticated carrier before TUN establishment, but this is not proof of a working routed website. Destination names/addresses, TCP ports and traffic remain visible to the trusted exit server. DNS throughput is very limited; use HTTPS API where available. No automatic fall back to direct TCP for relay routes.
QA: compile Go and Android, carrier v2 interop (DNS/API), tampered frames, request retry, IP/port filtering, TLS/non-TLS TCP, UDP block, TUN routing for both engines, stop/reconnect and independent settings. All NOT RUN.

## Local HTTPS API UDP (experimental, source / NOT RUN)
The local whitelist HTTPS API profile has an opt-in UDP switch (off for existing profiles). The relay must explicitly allow UDP destinations with its separate `-udp-ports` flag; for example add `-udp-ports 443,3478` to the local-proxy HTTPS server invocation. UDP is disabled by default on the server. Only enabled public destination ports are reachable, and UDP and TCP allowlists are separate. The existing encrypted v2 HTTPS framing adds op 6 (connect UDP to the previously submitted destination), 7 (send exactly one datagram), 8 (poll for one datagram) and 9 (capability probe). Reply status 3 carries one datagram, including an empty one; status 0 means no datagram. Requests retain replay caching; the fixed upstream v1 rejects these operations; DNS requires the explicit experimental extension below. No direct fallback. Up to 8192 payload bytes per datagram, eight active destination flows per authenticated loopback SOCKS5 UDP association, with idle expiry; oversize packets and fragmented SOCKS datagrams are dropped. The global UDP setting and explicit routing policy remain authoritative. Existing DNS policy is unchanged. This is UDP carried over HTTPS POST, not native QUIC, MASQUE or raw IP; sequential polling and HTTPS request latency may impair calls, QUIC and games. Ordinary/remote VPN ingress remains TCP-only (inner UDP depends on the VPN protocol). Actual Xray/sing-box SOCKS UDP interoperability, routed traffic, datagram boundaries, replay, idle/cancellation, DNS/TCP regression and APK/Go builds are all NOT RUN.

## Experimental local-whitelist DNS UDP (source / NOT RUN)
Enable a separate UDP option for the local DNS carrier only when the authoritative relay is explicitly started with `-local-proxy`, a DNS listener and configured delegation, `-udp-dns` and a separate permitted UDP port list (`-udp-ports`). Default remains TCP-only. The client and server split one datagram into encrypted ordered v2 operations: op 10 appends bounded upload fragments; op 11 emits a single UDP datagram; op 12 polls/reads bounded response fragments (status 4 more, 3 final, 0 no datagram). Replay preserves exact responses, and TCP/API UDP and DNS UDP sessions cannot interchange their datagram operations. Maximum payload 1500 bytes; larger datagrams are dropped, and no incomplete upload is transmitted. Only local whitelist proxy routes can use it; subscription and fixed VPN DNS remain TCP-only. This is an experiment for small, infrequent UDP datagrams: one packet can require dozens of DNS queries, making calls, streaming or QUIC likely impractical. No direct fallback. Requires upgraded server and client. Device, network, replay/fragmentation and build QA NOT RUN.

## ICMP relay (experimental IPv4; source / NOT RUN)
The optional ICMP carrier uses unprivileged Android ping sockets, with a separate authenticated AES-256-GCM envelope around the existing relay frames. A server listens explicitly with `-icmp` (local IPv4 bind address); it requires CAP_NET_RAW and an operator-owned IPv4 host. Disable unused HTTP/DNS listeners as desired. Ordinary echo replies do not satisfy the authenticated check. Fixed TCP uses `-target`; dynamic local-whitelist TCP/UDP and fixed QUIC UDP ingress use a separate `-local-proxy` instance/key and explicitly allowed destination ports. In the app choose ICMP relay in the corresponding independent scope, enter the server's public IPv4 and key, and configure the exact upstream if applicable. TCP stream chunks and UDP datagrams are limited to 1350 payload bytes; oversize UDP is discarded, not truncated. The app checks an authenticated server exchange before use; no direct fallback. IPv6 is not implemented. Server raw-socket privileges are separate from Android's unprivileged client access. Performance and actual network reachability are not established; compilation and device QA NOT RUN.

## TURN TCP window (TW16; source / NOT RUN)
New TURN peers advertise TW16 after TCP connection establishment. With a compatible native AAR, Android uses independent send/receive on a shared protected TURN allocation, separate upload and download sequence spaces, and up to 16 outstanding 1024-byte blocks per direction per TCP stream. The peer buffers and deduplicates out-of-order uploads, writes in order, retains downstream blocks until cumulative acknowledgement, and supports TCP upload EOF. Missing responses are retried individually; a no-data response is polled with bounded backoff. Existing authenticated envelopes, target/port restrictions and no-direct-fallback policy are unchanged. A legacy peer or native AAR uses the original ordered TURN exchange; UDP is unchanged. Upgrade both the app's native AAR and the Go relay to enable TW16. No coturn configuration/version change is required. Build and real network performance NOT RUN.
