# Gateway live admission, diagnostic 0.9.9.14.24
The real Internet path is intentionally not enabled. AOSP UpstreamNetworkMonitor.getCurrentPreferredUpstream prefers a TEST network if present, but may fall back to the ordinary network on loss. Tethering hardware and BPF offloads must be independently controlled; an app watchdog and VPN lockdown for app UIDs do not prove forwarding isolation.
References:
- https://android.googlesource.com/platform/packages/modules/Connectivity/+/3be9640add19a130d126f7cba3f2f775354ac7/Tethering/src/com/android/networkstack/tethering/UpstreamNetworkMonitor.java
- https://source.android.com/docs/core/ota/modular-system/tethering
- https://source.android.com/docs/core/data/tethering-offload

Run live admission with normal hotspot and VPN stopped. Read-only status only, never enables forwarding. Or run the existing complex offline fixture with the existing PowerShell script: after successful cleanup, the same admission audit is appended to the report. Offline PASS cannot promote live status. No real IPv4, IPv6, DNS, disconnect or process-death test is claimed.

Future independent backend must deny all downstream-to-physical traffic including DNS to handset forwarders and IPv6, with atomic enforcement across core loss, service death, upstream change, and offload. Prove this using controlled endpoints and packet capture on a separately isolated uplink, then enable a real forwarding candidate. Never use a callback alone as a kill switch. Do not reset unknown preference as if restored.
