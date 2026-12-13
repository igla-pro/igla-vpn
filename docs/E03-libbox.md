# E03 — libbox v1.14.9 integration evidence (2026-12-13)

Status: source API reviewed; AAR and generated Java ABI NOT RUN / pending CI evidence; E03 implementation OPEN.
Target: igla-vpn-0.7. Observed initial HEAD 94ed43f5a9440308641fee2b9fb7c497cd617f8f still contains the 0.6 TunnelService with inline Xray controller; no committed EngineManager/XrayAdapter. Do not replace it with a second concurrent tunnel. Reconcile E01/E02 with the owner's local Codex work first.

## Upstream lock
- Source: https://github.com/SagerNet/sing-box/tree/45705f2fd5aaece9b64ee55802b5ec04e658c6a0
- Tag: v1.14.9; GitHub commit signature verified.
- Upstream go.mod: Go 1.26.0, github.com/sagernet/gomobile v0.1.12.
- Official builder: cmd/internal/build_libbox/main.go; OpenJDK 17; Android main API 24 and legacy API 21. Main variant for igLA minSdk 26; includes with_quic.
- cmd/internal/build_shared/sdk.go prefers NDK 28.0.13004108; private build script requires this exact version.
- LICENSE: GPL-3.0-or-later and additional naming restriction. No full AAR or APK publication, no default Gradle dependency, no binary upload until B04 decision and compliance review. Xray-only build unchanged.
- AAR SHA-256: UNKNOWN until successful build. Dependency module inventory is not a complete license audit or SBOM. B03 and B05 remain OPEN.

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

Remaining: verify CI result, validate Java ABI, confirm E01/E02 branch state, implement adapter and platform bridge, test lifecycle/DNS/IPv4/IPv6/UDP/protect, B03 notices/SBOM, B04 owner decision, B05 ELF and APK alignment/size. All runtime results NOT RUN. No change to application source, design or signing.
