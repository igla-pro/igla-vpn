# E03 — libbox v1.14.9 integration evidence (2026-12-13)

Status: official AAR build and selected generated Java ABI inspection PASS (run 49108816683); E03 implementation OPEN.
Target: igla-vpn-0.7. Observed initial HEAD 94ed43f5a9440308641fee2b9fb7c497cd617f8f still contains the 0.6 TunnelService with inline Xray controller; no committed EngineManager/XrayAdapter. Do not replace it with a second concurrent tunnel. Reconcile E01/E02 with the owner's local Codex work first.

## Upstream lock
- Source: https://github.com/SagerNet/sing-box/tree/45705f2fd5aaece9b64ee55802b5ec04e658c6a0
- Tag: v1.14.9; GitHub commit signature verified.
- Upstream go.mod: Go 1.26.0, github.com/sagernet/gomobile v0.1.12.
- Official builder: cmd/internal/build_libbox/main.go; OpenJDK 17; Android main API 24 and legacy API 21. Main variant for igLA minSdk 26; includes with_quic.
- cmd/internal/build_shared/sdk.go prefers NDK 28.0.13004108; private build script requires this exact version.
- LICENSE: GPL-3.0-or-later and additional naming restriction. No full AAR or APK publication, no default Gradle dependency, no binary upload until B04 decision and compliance review. Xray-only build unchanged.
- AAR SHA-256 (observed run 49108816683): 2c3474bf941f207bee8a3e649fc9f604f540191de3ef1a31a0c82f216804ee0c. Dependency module inventory is not a complete license audit or SBOM. B03 and B05 remain OPEN.

## Confirmed Go signatures (not inferred Java signatures)
Source: experimental/libbox/setup.go, command_server.go, platform.go, tun.go, service.go, all at locked commit.
- Setup(*SetupOptions) error; Version() string.
- NewCommandServer(CommandServerHandler, PlatformInterface) (*CommandServer, error).
- CommandServer.Start() error; StartOrReloadService(configContent string, options *OverrideOptions) error; CloseService() error; Close(); ResetNetwork().
- StartOrReloadService dereferences options: supply non-null OverrideOptions.
- CommandServerHandler has ServiceStop, ServiceReload, GetSystemProxyStatus, SetSystemProxyEnabled, TriggerNativeCrash, WriteDebugMessage, ConnectSSHAgent. Callbacks must not expose secrets or grant unneeded shell/agent access.
- PlatformInterface.OpenTun(TunOptions) (int32, error); AutoDetectInterfaceControl(int32) error; UsePlatformAutoDetectInterfaceControl() bool. Platform also exposes LocalDNSTransport, GetInterfaces, default interface monitor, connection ownership and optional features.
- TunOptions.GetDNSServerAddress returns (StringIterator,error), not a single string; GetDNSMode returns *StringBox. RoutePrefix iterators contain address and prefix.
- service.go OpenTun flow gets the Android FD and duplicates it in native code. Keep original ParcelFileDescriptor under platform ownership, close after core stops; do not detach or share with Xray. Verify exact cleanup on start failures and revoke.
- SetupOptions.CommandServerListenPort=0 uses a Unix socket under BasePath; use private app directories. Upstream saves config snapshots; treat them as credential-bearing, do not export/log them.
- Keep Android network monitor on underlying non-VPN network; protect outbound sockets with VpnService.protect and fail when protection fails. DNS and routing require actual end-to-end tests. No direct fallback.
- Verify full javap output before implementing Java bridge; do not assume Go names map 1:1 to Java or claim the adapter works without compilation and device tests.

## Build and verification
Run bash tools/build-libbox-private.sh /absolute/private/output-parent on a supported environment. Script verifies the full upstream commit, invokes upstream builder, records module inventory, AAR checksum, native entry listing and javap signatures. Public GitHub Actions verification prints metadata/signatures only, does not upload AAR or APK from libbox job. It is not a full app build or license approval.

Remaining: review the captured Java ABI for implementation, confirm E01/E02 branch state, implement adapter and platform bridge, test lifecycle/DNS/IPv4/IPv6/UDP/protect, B03 notices/SBOM, B04 owner decision, B05 ELF and APK alignment/size. All runtime results NOT RUN. No change to application source, design or signing.

## Successful CI evidence — 2026-12-13

- Run: https://github.com/igla-pro/igla-vpn/actions/runs/49108816683
- Job: 151063586436, conclusion success, build-script commit 304be7c137d41189098441e2f0a8345c825d7a27.
- Actual javap -public -s output for the 14 inspected classes/interfaces: [libbox-javap.txt](libbox-javap.txt), extracted from job logs by removing timestamps. Use these exact declarations and JVM descriptors; this is not a dump of every class in the AAR.
- Source commit: 45705f2fd5aaece9b64ee55802b5ec04e658c6a0.
- AAR SHA-256: 2c3474bf941f207bee8a3e649fc9f604f540191de3ef1a31a0c82f216804ee0c
- classes.jar SHA-256: 824500bedc4b8568c6317235a6e812ad539e7b21d51002d3f2d1efeeb6ea7e60
- Original java-api.txt SHA-256 reported by CI: 6611f5ad954fd1b97e8ebe10628d9c37543ca17e014d8a6bce6d13f7c2396929. The log-extracted text may have different whitespace; this hash refers to the original file.
- Observed tool versions: Go 1.26.0, OpenJDK Temurin 17.0.21.1+2, NDK 28.0.13004108, gomobile v0.1.12, gobind v0.1.13 (actual binary metadata differs from requested v0.1.12; investigate before claiming reproducibility).
- Native entries: jni/{armeabi-v7a,arm64-v8a,x86,x86_64}/libbox.so. Presence is confirmed, alignment and runtime tests remain NOT RUN.
- Confirmed Java signatures include Libbox.setup(SetupOptions), Libbox.checkConfig(String), Libbox.newCommandServer(CommandServerHandler, PlatformInterface), CommandServer.startOrReloadService(String, OverrideOptions), PlatformInterface.openTun(TunOptions), PlatformInterface.autoDetectInterfaceControl(int), TunOptions.getDNSServerAddress() returning StringIterator.
- The actual AAR and classes.jar were deliberately deleted by CI and are not downloadable artifacts. Do not use their hashes as a promise that another build is byte-identical. Do not trigger a new build just to read the API.
- E01/E02 were absent from remote branch at inspection; reconcile local work before integration. B03-B05 remain open; no full distribution before owner GPL decision. App integration and runtime tests remain NOT RUN.

## Private Android integration

Version v1.14.9 from the owner-provided private artifact was inspected without rebuilding it. Every entry in its SHA256SUMS matched. The AAR SHA-256 matches the lock above and it contains `libbox.so` for arm64-v8a, armeabi-v7a, x86 and x86_64. Both libbox and the Xray AAR contain classes in `go.Seq` and `go.Universe`; combining the two archives in this APK is not supported.

The normal configuration uses Xray. Explicitly setting `IGLA_PRIVATE_LIBBOX_AAR` to an absolute path outside the repository selects the private sing-box configuration. Gradle checks the pinned SHA-256 and includes exactly one engine. Use the debug variant for private QA. Keep the archive and any resulting APK private until B04. No binary is checked in.

Both configurations use the existing Android VPN service and its serialized lifecycle. The private adapter accepts plain Shadowsocks profiles with numeric server addresses. The platform bridge opens TUN, protects HTTPS/DNS and proxy sockets using the JVM callback, and keeps the original TUN descriptor across profile changes while libbox closes its duplicate. DNS from the tunnel is handled by the sing-box resolver using HTTPS through the selected Shadowsocks outbound. Autopick and latency verification are unavailable in the private configuration until a verified probe path exists.

E03 remains open pending compile and device QA (NOT RUN), hostname bootstrap, and a separately approved plan for multi-engine packaging. Check Android interface callbacks, failed starts and rollback, FD closure, DNS, TCP/UDP and IPv4/IPv6. E04 depends on a separately pinned Hysteria2 Android binding. B03–B05 remain open.

## Mandatory connect/switch verification (implementation; QA pending)

Initial manual connection validates the profile and probes the configured outbound before opening Android TUN. For libbox, the generated preflight config contains no inbound/listener, retains the proxy-only route and DNS, and uses CommandServer.newHTTPClient() (upstream v1.14.9 command_server.go routes through the active box router; do not use Libbox.newHTTPClient/TrySocks5). libbox HTTP Execute accepts HTTP 200; fixed Google/Cloudflare HTTPS endpoints are tried with bounded Java waits. A timed-out native call may persist until service closure; cancellation and teardown require device QA. No simultaneous command servers. For a libbox switch, the previous core stops before probing, while the original TUN is retained. Failed verification restores and verifies the previous config or disconnects with an error. Xray uses its existing standalone probe. Both engines verify the started core before reporting ACTIVE. These checks measure routed outbound HTTPS, not full Android TUN traffic or bandwidth. Standalone sing-box batch probe remains unavailable. Runtime and B04/B05 remain open.

## Device diagnostic follow-up
A device reported generic proxyerror on both HTTPS targets. This revision adds allowlisted error categories and a separate protected TCP reachability check for sing-box preflight. TCP success is never accepted as authenticated proxy or HTTPS success. Native warning messages are categorized only if delivered to the existing debug callback; raw logs are not retained. The separate Check server action uses the serialized service with no TUN, and does not auto-connect. DNS and Shadowsocks authentication are not independently proven; a known-working user profile is needed for device comparison. Standalone batch probe remains disabled.

## Initial socket protection diagnostic
Device check-only run returned TCP socket protection failed and both routed HTTPS checks failed. This proves the TCP diagnostic aborted before connect, not that the remote server was unavailable. During initial no-TUN preflight only, use the current default network if Android reports INTERNET and NOT_VPN and VPN consent remains granted; bind the native socket via a duplicated FD and Java diagnostic socket to that network. Do not select a different underlying network in this branch. With a retained or established TUN, VpnService.protect remains mandatory. No direct HTTP fallback is added. The relationship to the native HTTPS routing error and actual device behavior remain to be tested.

## Missing interface flags
Device reported TCP reachability (116 ms) but native routed HTTPS still failed. Source review identified a concrete bridge defect: SingBoxPlatform.describe never set NetworkInterface.flags. Upstream v1.14.9 experimental/libbox/service.go converts raw flags via link_flags_unix.go; route/network.go UpdateInterfaces filters on net.FlagUp; common/dialer/default_parallel_interface.go rejects an empty interface set. Set Linux IFF_UP/LOOPBACK/POINTOPOINT/MULTICAST using Java NetworkInterface state. Do not fabricate IFF_UP for down interfaces. Classify no-available-interface errors explicitly. The defect is verified by source review; device success is not yet verified.

## User-traffic verification and speed
Previous runtime QA verified the core's own requests, not TUN packet delivery. For sing-box, verify ordinary HTTPS via Android's current TRANSPORT_VPN Network before declaring ACTIVE, with no physical-network fallback. Read a bounded HTTPS Range sample (256 KiB automatically, 1 MiB manually) from Hetzner's published test file and display approximate decimal Mbps including request latency. A speed endpoint failure alone is not evidence the tunnel is down. Xray excludes the host UID; explicitly label its TUN unverified in the app until a safe independent-UID architecture is available. External-UID runtime QA is needed for both engines. No upload speed measurement yet.

## Independent TUN failure and IPv4 peer address
Runtime QA 49130279908 (b6995c9) reproduced sing-box's connected-but-no-traffic state. The controlled Shadowsocks log showed IPv6 connects failing with Network is unreachable, and no post-connect IPv4 request to the 198.18.0.1 fixture. Xray passed independent UID HTTPS plus exact 1 MiB download (8.877 Mbps) and upload (19.240 Mbps). Reviewing the pinned sing-tun 9920e8469dfc stack_system.go shows that the system TCP stack rewrites inbound packets to use inet4Address.Next() as the source of the synthetic peer. The previous 10.83.0.2/30 therefore used the broadcast address .3. Use 10.83.0.1/30, with usable peer .2, and regression-test the actual generated inbound. This is a concrete address defect and a candidate cause of IPv4 loss; verify with the same external-UID fixture before claiming resolved. IPv6 is not disabled; lack of IPv6 egress on the fixture is distinct. Move ACCESS_NETWORK_STATE into the common manifest for TunTraffic lint.
