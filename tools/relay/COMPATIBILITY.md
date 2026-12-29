# Experimental carrier compatibility (source only)

| Carrier | Subscriptions | VPN TCP ingress (v2) | QUIC VPN ingress (v2) | Local whitelist TCP | Local whitelist UDP |
|---|---|---|---|---|---|
| DNS relay | yes | yes | no | yes | experimental, explicit server flag |
| HTTPS API relay | yes | yes | HY2 Xray/sing-box, TUIC sing-box | yes | experimental |
| ICMP relay | yes, IPv4 | yes | HY2 Xray/sing-box, TUIC sing-box | yes | experimental, max 1350 |
| MASQUE relay | yes | yes | no | yes | experimental, max 1024 |
| TURN (UDP/IPv4) | yes | yes | no | yes | experimental, max 1024 |
| WebRTC DataChannel (IPv4) | yes | yes | no | yes | experimental, max 1024 |
| Yandex/VK/Selectel S3 mailbox | yes | yes | no | yes | experimental, high latency |

All relay carriers require an operator-controlled, configured server. A VPN ingress is not a replacement for a VPN server. The Android client derives its destination from the selected VPN profile; configure the relay's v2 local-proxy server with permitted public destination ports. Old fixed v1 TCP configurations remain compatible only for their previously stored exact target. Subscriptions still use fixed v1 targets. Local whitelist mode uses
the existing local TUN route policy; Direct, ByeDPI and Block rules are separate.
Relay ingress and extra entry chain are mutually exclusive; VPN ingress requires
the existing compatible global routing mode without VPN+ByeDPI. No silent direct
fallback. Subscription auto only tries explicitly selected methods.

ECH, HTTP/3, ECH + fragment, Fronting, ByeDPI and their explicit subscription
combinations remain separate from these relay modes; their support is not proof
that any given network permits them. Native AAR, APK, server setup, integration,
MTU, device traffic and all other runtime checks: NOT RUN.

## TURN performance stage 1 (source only / NOT RUN)
- Android allocates at most four independent TURN sessions lazily, with stable lane assignment by authenticated stream ID. A failed lane is reopened independently; reply authentication and sequence checks run before that lane is released. The request's inner frame is retained across its retry.
- TURN TCP polling uses a short read wait while downloading and a bounded idle backoff. The Go relay limits a TURN upload's downstream wait to 3 ms and an empty poll to 15 ms; unrelated server sessions no longer wait on a socket while holding the global session-map lock.
- Existing frame format, 1024-byte data limit, keys, port allowlists and authenticated replay protection are unchanged. No coturn or native AAR upgrade is required by these source changes, but coturn must allow up to four allocations per authenticated client. Rebuild Android and the Go peer.
- This is parallelism across streams, not a sliding window within one stream. Each individual stream still waits for each acknowledged block, so its throughput remains RTT-limited. Next stage: versioned windowed transfer with independent ACKs and loss recovery. Measure concurrent and single-stream throughput, packet loss/reordering, cleanup, memory, subscription and both VPN engines before release.
