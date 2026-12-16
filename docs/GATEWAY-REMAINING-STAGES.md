# Transparent Gateway: remaining stages

Baseline: 0.9.9.11 real Android 15 runtime PASS (run 49823161443): TUN creation, test network registration, ordinary app observation, default unchanged, cleanup. Not a tethering test.

0.9.9.12 adds fixed read-only TetheringManager API inventory via the already authorized shell UserService. It does not call setters or start/stop tethering. The release policy is a testable acceptance gate, not a data-plane enforcement mechanism. Production Gateway remains disabled.

## 1. Upstream ownership and rollback
AOSP TetheringManager exposes setPreferTestNetworks(boolean), affecting all test networks. No corresponding getter was found in the inspected AOSP main source. UpstreamNetworkMonitor selects a test network if available and otherwise returns to normal upstream selection. Method presence does not prove authorization or actual selection. Record preference before a change and verify restoration, no other test networks, no active clients, confirm actual upstream through callback. If prior state cannot be established reliably, only test on a disposable controlled system. Never claim safe selection from setter return alone.
Sources:
- https://android.googlesource.com/platform/packages/modules/Connectivity/+/75cd08977dce9f5a9bb24846743860e1ed8f0b01/Tethering/common/TetheringLib/src/android/net/TetheringManager.java
- https://android.googlesource.com/platform/packages/modules/Connectivity/+/265216ba409510a2a542df76d91d7415d93ddf7d/Tethering/src/com/android/networkstack/tethering/UpstreamNetworkMonitor.java

## 2. Datapath
Current Xray session accepts a borrowed host TUN FD; sing-box reports usesHostTun=false and creates its own TUN through its service adapter. Existing native release must be reused. A distinct gateway descriptor, packet path, core ownership and shutdown order need verification; never pass raw FD numbers across processes (use ParcelFileDescriptor transfer). Existing LAN HTTP/SOCKS listener is not transparent tethering. Test TCP, UDP, DNS, IPv4, IPv6 and MTU with a controlled independent peer. Unsupported families must be blocked, not routed directly.

## 3. Fail closed
Prefer-test-network is not a kill switch. Stopping tethering after a callback can race with Android fallback. Need independently verified enforcement preventing direct client traffic even during VPN/core/manager death, TUN teardown, upstream loss, app process death, boot or handover. Keep gateway disabled if no enforceable mechanism exists without root. Measure leaks from a separate client and observe normal upstream. Do not conflate Android VPN lockdown (phone traffic) with tether-client protection.

## 4. External client validation
Require a physical hotspot/USB client or equivalent isolated test topology, known endpoint, baseline and VPN exit comparison, IPv4/IPv6/DNS/TCP/UDP tests, repeated failure injections and recovery. An emulator's own app request is not an independent tether client. No general availability claim until these tests pass on supported devices. Existing proxy-based sharing remains unchanged.
