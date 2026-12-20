# Native extras — AWG-01 / BYEDPI-01

Optional native-library preparation for igLA VPN based on 0.9.9.65.
This is an internal integration stage, **not an enabled VPN engine or an APK release**.

- AmneziaWG: official Android JNI userspace core, release v3.1.20260814.
  Only `libwg-go.so` is retained. No competing VpnService and no wg/wg-quick
  tools are bundled. The low-level JNI declarations live in the app under
  `org.amnezia.awg.GoBackend`; they are not invoked by the existing engines.
  The Go engine is MIT; the upstream Android integration
  is Apache-2.0. Review transitive licenses and required notices before release.
- ByeDPI: original upstream MIT C project v0.17.3, not the GPL Android app.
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
traffic availability. No remote strategy downloader or full VPN integration
is enabled yet.

## Next implementation gates (not run)

1. Integrate the AmneziaWG native JNI API using the existing application's
   single VPN service, explicit host TUN FD ownership and protected UDP
   sockets; parse AWG profiles with strict field validation and preserve
   peer-negotiated parameters. Add handshake and routed traffic checks.
2. Validate the new diagnostic runner and FD IPC on Android, including failure
   and cancellation. Then integrate the tested proxy into the existing single
   VPN service with VpnService.protect, TUN routing, full DNS/UDP policy, network
   changes, trusted strategy imports and explicit fallback. Avoid a second
   Android VpnService.
3. Verify actual output ABI, 16 KiB ELF/APK compatibility, shutdown and
   reconnect, no DNS/routing leaks, size and battery on device; keep current
   Xray/sing-box regression checks intact. Review transitive notices.
4. Enable the feature only following QA and release approval.

Status: source lock, build/packaging implementation, ranking and local HTTPS
diagnostic runner/UI prepared. Native build, signing, APK and runtime tests
NOT RUN; full VPN integration remains pending.
