# Experimental MASQUE carrier

The Android client uses HTTP/3 extended CONNECT-UDP and context-0 HTTP
Datagrams to reach a colocated igLA relay. This is a fixed-destination proxy,
not a general-purpose MASQUE server. Use an operator-controlled TLS certificate
and the same 64 lowercase hex key for the proxy and relay.

- Configure the relay's `-masque-udp 127.0.0.1:8444` listener with either a
  fixed target or local-proxy mode, and its existing target/port restrictions.
- Run the MASQUE proxy with the matching `-relay-port`, certificate and
  TLS private key; the public listener needs UDP 443.
- Configure the Android endpoint as
  `https://relay.example.org/.well-known/masque/udp/127.0.0.1/8444/`.
  The proxy only accepts that exact loopback target and authenticates the client.
- Local mode optionally supports UDP payloads up to 1024 bytes. Fixed TCP
  subscription and VPN ingress are supported in source. Fixed QUIC VPN ingress
  is intentionally disabled: this payload budget is below QUIC's initial MTU.

No direct fallback. Proxy TLS and original application TLS are verified.
Native AAR rebuild is required. Go dependency resolution, builds and traffic
tests have not been run; go.sum has not yet been generated.
