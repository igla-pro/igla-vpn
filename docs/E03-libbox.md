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

## Android implementation in progress

`app/src/privateLibbox` contains the adapter and platform bridge against the captured Java signatures. This directory is intentionally outside the active Gradle source sets. The Xray build has no libbox dependency, and no APK or AAR is added. The private manifest contains the network-state permission needed by the bridge.

- `SingBoxAdapter` validates a generated configuration, initializes libbox in app-private directories, starts the command server and service, and releases them before closing Android's TUN descriptor. Its initial configuration is limited to plain Shadowsocks links with numeric server addresses. Hostnames need a separate bootstrap resolver to avoid a DNS dependency on the connection being established.
- `SingBoxPlatform` translates addresses and DNS from `TunOptions` into a full-route Android TUN. It protects outbound sockets with `VpnService.protect`, reports eligible non-VPN interfaces and refuses optional shell, agent and bridge operations. DNS port 53 from TUN is handled by the sing-box resolver with HTTPS through the Shadowsocks outbound.
- The next integration needs a private verified AAR and an artifact inventory check for gomobile Java classes (including `go.Seq`) and native library coexistence with Xray. Wire the adapter into the existing service's serialized lifecycle only after resolving this. A second service or a direct fallback must not be added. Check that default interface callbacks, FD ownership on failed opens and stops, DNS, TCP/UDP and IPv4/IPv6 work in the private variant before exposing engine selection.
- E03 remains OPEN. Bridge compilation and runtime acceptance: NOT RUN. Full distribution remains blocked by B04.
