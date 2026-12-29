# DNSTT + SSH (experimental)
Separate transport, not compatible with igLA DNS relay. The server must be a standard dnstt-server that forwards to SSH (TCP 22). SSH password authentication and TCP forwarding must be permitted for a dedicated account. Use a trusted SSH host key SHA256 fingerprint; never bypass verification. No UDP destination support, no direct fallback.
Build with Go 1.25+, Android NDK, and the existing Android build configuration:
```sh
IGLA_DNSTT_NATIVE=1 ./gradlew :app:assembleDebug
```
The build compiles pinned upstream dnstt-client v1.20260501.0 (CC0) and a separate Go SSH bridge for arm64-v8a and x86_64. The existing core AARs/signing configuration are unchanged. Select DNSTT + SSH in transport presets, enter the delegated DNS zone, optional numeric UDP DNS resolver, server public key, SSH login/password and pinned SSH fingerprint. Credentials are stored by the existing encrypted RelaySettings. Java binds and protects the DNS socket on the physical network. DNS datagrams are the carrier; only TCP destinations can pass through SSH. Verify subscriptions, Xray and sing-box separately.
Build and live device tests pending.
