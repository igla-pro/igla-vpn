# Experimental carrier compatibility (source only)

| Carrier | Subscriptions | Fixed VPN TCP ingress | Fixed QUIC VPN ingress | Local whitelist TCP | Local whitelist UDP |
|---|---|---|---|---|---|
| DNS relay | yes | yes | no | yes | experimental, explicit server flag |
| HTTPS API relay | yes | yes | HY2 Xray/sing-box, TUIC sing-box | yes | experimental |
| ICMP relay | yes, IPv4 | yes | HY2 Xray/sing-box, TUIC sing-box | yes | experimental, max 1350 |
| MASQUE relay | yes | yes | no | yes | experimental, max 1024 |
| TURN (UDP/IPv4) | yes | yes | no | yes | experimental, max 1024 |
| WebRTC DataChannel (IPv4) | yes | yes | no | yes | experimental, max 1024 |
| Yandex/VK/Selectel S3 mailbox | yes | yes | no | yes | experimental, high latency |

All relay carriers require an operator-controlled, configured server. A fixed
VPN ingress is not a replacement for a VPN server. Local whitelist mode uses
the existing local TUN route policy; Direct, ByeDPI and Block rules are separate.
Relay ingress and extra entry chain are mutually exclusive; VPN ingress requires
the existing compatible global routing mode without VPN+ByeDPI. No silent direct
fallback. Subscription auto only tries explicitly selected methods.

ECH, HTTP/3, ECH + fragment, Fronting, ByeDPI and their explicit subscription
combinations remain separate from these relay modes; their support is not proof
that any given network permits them. Native AAR, APK, server setup, integration,
MTU, device traffic and all other runtime checks: NOT RUN.
