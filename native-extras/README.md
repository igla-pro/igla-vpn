# Native extras — AWG-01 / BYEDPI-01

Optional native-library preparation for igLA VPN based on 0.9.9.65.
This is an internal integration stage, **not an enabled VPN engine or an APK release**.

- AmneziaWG: official Android JNI userspace core, release v3.1.20260814.
  Only `libwg-go.so` is retained. No competing VpnService and no wg/wg-quick
  tools are bundled. The low-level JNI declarations live in the app under
  `org.amnezia.awg.GoBackend`; they are not invoked by the existing engines.
  The Go engine is MIT; the upstream Android integration
  is Apache-2.0. Review transitive licenses and required notices before release.
- ByeDPI: original upstream MIT C project, main commit 97bdf6b, not the GPL Android app.
  The Android PIE executable is packaged as `libigla_byedpi.so` (not a
  loadLibrary/JNI library). It is a local SOCKS proxy and does not provide
  a VPN, IP concealment, encryption, or guaranteed DPI bypass by itself.
- Exact upstream commit IDs are in `sources.lock`. No existing Xray/sing-box
  binaries, signing configuration, or QA workflows are replaced.

## Build separately (Linux x86_64, Java 17+, SDK 36 and listed NDK)

```sh
bash native-extras/build.sh /protected/dual.aar /protected/native-extras.aar
```

The builder uses independent temp directories, validates upstream tags,
extracts only the new native artifacts, verifies ELF architecture and 16 KiB
load segments, embeds direct licenses/source pins, and prints SHA-256.
It derives the ABI set from the existing protected dual AAR, preserving
its architecture coverage. Go/module/toolchain dependencies are acquired by
the upstream build; release provenance and transitive notices remain a gate.

To opt into **packaging only** for an internal build, set the existing
`IGLA_PRIVATE_DUAL_AAR` and its standard integrity controls as before, plus
`IGLA_PRIVATE_EXTRA_AAR=/protected/native-extras.aar` and
`IGLA_PRIVATE_EXTRA_AAR_SHA256` to the independently reviewed output digest.
The existing build stays unchanged when those variables are unset. The
optional build extracts native binaries to allow a later controlled PIE
process; its package size can differ. Do not use it as a release yet.

## BYEDPI-02 — local HTTPS diagnostics

The optional APK now exposes a ByeDPI diagnostics entry in Settings only
when the packaged native executable is present and executable. A foreground
dialog accepts up to 20 named strategies and six HTTPS hostnames, including
pasted lists in `name | parameters` format. The initial candidates are
unverified examples, not a claimed working regional strategy database.
Only supported, bounded position parameters are accepted; command execution
uses an argument vector, never a shell. Listener and protection arguments
are owned by the application.

Each candidate starts a separate loopback SOCKS process, uses the upstream
SCM_RIGHTS protection request to bind outbound sockets to the captured
ordinary network, and performs a real TLS/HTTP request through SOCKS with
certificate and hostname verification. A direct DNS lookup is deliberate
for this diagnostic; no direct fallback for HTTPS is performed. Testing is
disallowed while a VPN is active. The process stops after each candidate or
on cancellation; the screen cancels on dismiss/pause. The fastest candidate
passing all selected hosts is recorded for the current per-boot network
fingerprint. A successful HTTPS response is not proof of global VPN or app
traffic availability. Later BYEDPI-03 through BYEDPI-06 describe integration and catalog updates.

## BYEDPI-03 — opt-in combined VPN entry

The diagnostic screen can enable the verified strategy as the next VPN
connection's local SOCKS entry. The exact argument snapshot is recorded
only after a successful diagnostic and reused only on the same per-boot
ordinary network. The option is off by default. When enabled, the service
starts the native process before the existing HTTPS preflight, keeps it
across the preflight-to-TUN transition, and protects and binds passed socket
FDs using its existing VpnService and ordinary network. It reuses the
existing two-hop Xray/sing-box configuration and post-TUN checks; only the
already validated VLESS TCP IPv4/no-Vision subset is permitted. Existing
chains conflict and are rejected. The service closes the proxy on failed
candidates, reconnect/rollback, cancellation and stop. Missing verified
strategy, incompatible profile or absent binary produces an explicit
failure, not direct fallback. Batch server checks are unchanged.

This is experimental source integration, not a verified release. Standalone integration is described below. Wider transports remain pending; BYEDPI-06 describes the catalog.

## AWG-02 — experimental single-peer AmneziaWG session

In an optional APK with libwg-go present, Settings exposes AmneziaWG.
The user explicitly pastes one AWG-quick configuration with Interface and
one Peer, and confirms the full-tunnel routes. A strict parser accepts
numeric interface/DNS addresses, full IPv4/IPv6 defaults and the known
upstream AWG fields; it rejects extra sections, scripts, unknown fields,
partial routes and inconsistent address families. Profiles and private
keys remain in process memory (not preferences, intents or logs).
The existing service receives the parsed profile once, resolves the
endpoint on the captured ordinary network, establishes its owned TUN and
provides a duplicated descriptor to Go. Native UDP socket protection and
network binding are required. ACTIVE is reported only after a positive
handshake timestamp and real routed HTTPS. A network-loss callback stops
the experimental tunnel. Disconnect and revocation use the existing
serial-worker teardown. No persistent AWG profile, Always-on, sharing,
split routing or automatic recovery is enabled; incompatible operations
are blocked. This path has not been compiled or runtime-tested.

## BYEDPI-04 — experimental standalone full-device mode

After a fully successful diagnostic on the current ordinary network, Settings
offers a serverless session. The verified strategy and exact diagnostic host
list are used once. The existing VPN service starts one protected loopback
ByeDPI process and confirms HTTPS through it before establishing the sing-box
TUN. The TUN forwards TCP to that SOCKS process; DNS port 53 is intercepted,
using HTTPS through the same proxy, with domain resolution in-core. Initially other UDP was rejected. BYEDPI-05 adds explicit UDP policy below. DNS
during preflight uses the captured physical network. The public IP is not hidden.
ACTIVE requires successful HTTPS through the Android VPN for every chosen
host. Process exit, loss of the captured network, revocation and disconnect
stop the session. No automatic recovery, split routing, sharing or Always-on.
Source implementation only, native/API compatibility and leak testing NOT RUN.

## BYEDPI-05 — UDP egress policy

Settings > ByeDPI persists an explicit choice: VPN (default), Direct, or Block.
Resetting general settings restores VPN. In the standalone/hybrid mode one
existing Xray or sing-box TUN routes TCP and HTTPS DNS via the protected local
SOCKS process. VPN mode requires a selected compatible remote profile and
preflights its HTTPS through the normal proxy-only engine before creating
the TUN; the matching engine is reused with that outbound as the UDP target.
The remote transport may itself use TCP or UDP. The local ByeDPI SOCKS
outbound is not used for app UDP under the VPN/direct/block policies. No direct fallback is configured; an
unavailable selected VPN fails activation. Direct is an explicit alternate
choice and does not hide the public IP. Block rejects non-DNS UDP.
DNS uses the existing scheme; Xray's DNS outbound handles A/AAAA (other query
types return empty), sing-box intercepts DNS port 53. Remote endpoint
bootstrap may use the protected ordinary network. TCP is not anonymized
in standalone/hybrid mode. HTTPS preflight and routed checks do not prove UDP
relay; UI states UDP has not been verified. Real STUN/TURN, voice, QUIC, DNS,
IPv4/IPv6 and leak/device tests are mandatory before release.

In the combined VLESS TCP entry mode, UDP is routed to the existing remote
VPN outbound by default, or explicitly direct/reject. The UDP policy takes
precedence over custom destination routing for non-DNS UDP; existing global
network blocks and DNS handling remain. Direct UDP under system Lockdown
is rejected. Other VPN modes and server scans are unchanged.

## BYEDPI-06 — public strategy catalog and bounded selection

The public igLA repository branch `feature/awg-byedpi` hosts
`native-extras/byedpi-strategies.txt` in the existing name | arguments
format. Fixed HTTPS origin, no redirects, strict UTF-8, 8 KiB/20 entries,
the existing native-option allowlist and bounded network I/O. No executable
code or shell commands are downloaded. Last valid catalog is kept on error.
Manual entries take precedence and duplicate names/argument vectors are
removed. Auto-update is enabled by default: at most one automatic attempt
per 24 hours, on app resume or entering ByeDPI settings on the ordinary
network. Manual refresh can bypass the interval. No background wakeups.
The source is a maintainer-controlled candidate catalog, not proof of
current DPI bypass; preserve its stable URL when releasing.

Auto-selection is separately enabled by default. The last verified exact
strategy and host set are reused only on the same per-boot ordinary-network
fingerprint. If missing or local HTTPS fails before TUN, try at most six
unique candidates within a nominal 45-second selection budget (a pending
DNS/socket operation can finish after the deadline); first fully successful
candidate is retained. Manual full ranking remains available. No recurrent
background probes and no changes to unrelated VPN server scans. This does
not automatically change a live tunnel, or retry solely because the remote
VPN server is unavailable; next connection rechecks the strategy.
Source only, runtime validation NOT RUN.

## BYEDPI-07 — native SOCKS5 UDP (experimental)

Standalone adds an explicit fourth policy, "Через ByeDPI", with no remote
VPN profile required. The pinned native executable already implements SOCKS5
UDP ASSOCIATE: the remote datagram FD goes through the same protected,
ordinary-network-bound IPC bridge as TCP. Remove --no-udp only for this
policy. Gate connection on a local UDP ASSOCIATE and FD ACK; do not interpret
that as proof of external UDP reachability. The routing core remains local
TUN-to-SOCKS (both Xray and sing-box are supported in source); all non-DNS
UDP targets the loopback SOCKS outbound. DNS keeps the existing interception
and DoH; no direct fallback is installed.

The custom strategy parser permits --udp-fake (or -a) with integer count
0–20. Existing trusted presets may also include native UDP fake counts.
HTTPS selection/cache remains TCP evidence, not independent UDP ranking.
After establishing the TUN and verifying HTTPS, send a STUN Binding Request
via the VPN-bound Android Network to stun.l.google.com:19302 and validate the
success response and random transaction ID. STUN failure is recorded as
unverified UDP while working TCP remains active. It does not establish that
all UDP traffic is blocked or that QUIC, voice, or IPv6 works.

The combined mode with this new policy still routes application UDP via the
remote VPN (not the ByeDPI SOCKS entry); existing policies and defaults are
unchanged. Native UDP-only transport profiles are unchanged. Standalone
ByeDPI does not hide the public IP. Build, device QA and leak tests NOT RUN;
dedicated UDP strategy ranking and an independent TUN implementation are
not included in this stage.

## Next implementation gates (not run)

1. Build and validate AWG-02 against the pinned native core: UAPI parsing,
   protect/bind, actual handshake, TUN IPv4/IPv6 and DNS, teardown and network
   loss. Extend persistence, supported profiles and recovery only after QA.
2. Validate the new diagnostic runner and FD IPC on Android, including failure
   and cancellation. Validate the experimental combined entry under the existing single VPN
   service, then add standalone TUN routing with full DNS/UDP policy, network
   changes, trusted strategy imports and explicit fallback. Avoid a second
   Android VpnService.
3. Verify actual output ABI, 16 KiB ELF/APK compatibility, shutdown and
   reconnect, no DNS/routing leaks, size and battery on device; keep current
   Xray/sing-box regression checks intact. Review transitive notices.
4. Enable the feature only following QA and release approval.

Status: source lock, build/packaging implementation, ranking and local HTTPS
diagnostic runner/UI, limited combined entry, experimental standalone TCP mode and AWG session
prepared. Native build, signing, APK and runtime tests NOT RUN; remaining
full integration and compatibility gates remain pending.

## ByeDPI main update (0.9.9.82)

The single packaged ByeDPI executable is built from upstream main at the exact
commit in sources.lock. The selective rebuild script accepts the previous
signature-verified APK and writes an extras AAR with byte-identical AWG and
new ByeDPI. Xray and sing-box remain in the existing protected AAR.
The host QA starts all 59 bundled presets and checks the SOCKS handshake,
SCM_RIGHTS request, ACK and closed-without-ACK behavior. No remote hosts are
contacted. This is not Android device or real DPI compatibility verification.

`bash native-extras/rebuild-byedpi.sh /path/to/previous-signed.apk /path/to/new-extras.aar`
