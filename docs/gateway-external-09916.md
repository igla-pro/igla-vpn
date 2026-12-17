# 0.9.9.16 — cellular external IPv4 diagnostic

This is NOT production VPN sharing. Android's preferred TEST upstream falls back to a normal upstream when TEST is lost; the phone has no independent forwarding firewall. The mobile operator may see fixed synthetic test packets. The client-side namespace and firewall limit the possible traffic, but cannot prove phone-wide leak protection. Never use a normal laptop network session, normal applications, personal data, multiple clients or USB tethering for this experiment.

## Requirements

Android 15 physical diagnostic, Shizuku shell UID 2000, selected VLESS/VMess/Trojan/SS profile supported by both cores. Mobile data on; Wi-Fi station, Bluetooth, VPN off; no other networks. One dedicated Linux Wi-Fi adapter (a Linux live system or dedicated USB Wi-Fi passed through to a Linux guest works if the driver supports moving the PHY). No external Internet/router needed. Linux root, iproute2, iw, nftables, Python 3, wpa_supplicant, ISC dhclient. Windows native client is not implemented for this online test; the existing offline PowerShell fixture is unchanged.

## Prepare client BEFORE connecting to the phone

Disconnect the selected Wi-Fi adapter from all networks. Use a dedicated adapter; stop host network-manager control of that adapter. Obtain the interface and PHY from iw dev. These commands are examples: replace wlan0/phy0 with the correct names. Do not move the interface used for a remote session. Use a trusted local Linux console. If any command fails, stop. The namespace should contain only lo and this adapter.

    sudo ip netns add iglaqa
    sudo ip link set wlan0 down
    sudo iw phy phy0 set netns name iglaqa
    sudo ip netns exec iglaqa ip link set lo up
    sudo ip netns exec iglaqa python3 /absolute/path/gateway-external-client.py --iface wlan0 --prepare

Only after CLIENT_GUARD_INSTALLED, turn on the phone's ordinary password-protected hotspot, and associate the adapter INSIDE the namespace. Use an existing root-owned WPA configuration for this hotspot (do not send credentials in reports). Keep the namespace isolated; do not run other programs in it.

    sudo ip netns exec iglaqa ip link set wlan0 up
    sudo ip netns exec iglaqa wpa_supplicant -B -i wlan0 -c /absolute/path/secure-wpa.conf
    chmod +x /absolute/path/gateway-external-dhcp.sh
    sudo ip netns exec iglaqa dhclient -4 -v -sf /absolute/path/gateway-external-dhcp.sh -pf /run/iglaqa-dhclient.pid -lf /tmp/iglaqa-dhclient.leases wlan0

The DHCP callback does not alter /etc/resolv.conf. If DHCP or association fails, do not use normal laptop Wi-Fi as a replacement. No general DNS is allowed in the namespace. The firewall remains in place on client exit.

## Run

1. Phone: select the existing known-good profile, keep VPN disconnected. Confirm one client on ap0, mobile data enabled and Wi-Fi STA/Bluetooth off.
2. Gateway: tap "внешний клиент IPv4 (изолированный эксперимент)"; acknowledge the client isolation and Android fallback warning.
3. Client:

    sudo ip netns exec iglaqa python3 /absolute/path/gateway-external-client.py --iface wlan0 --run

Phone measures direct mobile IPv4 egress, creates and leases a TEST TUN, temporarily prefers TEST as upstream, requires selection of that exact network. The client challenge runs through the actual native core. Each core must match the independently measured VPN egress, distinct from the direct egress. Fixed HTTPS trace and UDP/TCP DNS, Cloudflare 256 KiB download/upload, IPv6 negative sample, and after-stop TCP/DNS sample + raw nonce marker. Speed numbers are small transfer samples including request/response overhead, not line-rate benchmarks. The speed IPv4 is resolved by the phone for speed.cloudflare.com, the client allows only that single IP:443 and uses normal TLS certificate and hostname validation. Client supplies its observed metrics; phone cannot independently attest its firewall. NO_ROUTE is reported separately from IPv6 rejection. Positive IPv6 not required in IPv4-only mode. Core stop tests do NOT simulate Android process death or prove independent kill switch.

4. Phone must stop hotspot before resetting preference=false, releasing lease, and removing the owned TUN. If interrupted, manually turn off AP immediately. On pending recovery, enable airplane mode, disconnect all external networks, then use offline recovery; never proceed while pending. Client keeps firewall until physically disconnected.
5. Disconnect adapter within namespace first; stop only its wpa_supplicant/dhclient processes; move PHY back to initial namespace with ip netns exec iglaqa iw phy phy0 set netns 1 (requires local root and driver support), then delete iglaqa and restore host network-manager control manually. Do not remove guard while still connected. For a disposable live system, disconnect and reboot instead.

Verdict PASS_EXTERNAL_IPV4_DIAGNOSTIC only means this fixed isolated diagnostic passed; production Gateway remains disabled. Actual physical testing, fallback races and independent phone filtering are unverified. No native library rebuild. USB, full reconnection on live upstream loss, and production integration remain separate.

## 0.9.9.16.1 manual experiment (no Kill Switch)
Separate opt-in bounded manual mode, no external script. Turn on mobile data and ordinary AP, leave Wi-Fi STA/Bluetooth/normal VPN off, do not connect client until MANUAL_READY. Choose Xray or sing-box. On one Windows or other client connect normally and compare https://1.1.1.1/cdn-cgi/trace or https://ipinfo.io/ip with tunnelIP. Use non-sensitive tests only. IPv4 TCP/UDP routed via selected profile, no direct outbound in native config, IPv6 not routed via the core. Android may bypass this at any moment, including startup/shutdown. DNS forwarding from real client must be verified physically. Stop with UI or 180s deadline; AP stop before preference reset and TUN teardown is best effort. No client verification or production admission. Keep activity open. If interrupted manually stop AP and follow offline recovery. No USB support yet.

## 0.9.9.16.2
Manual-only: failed or equal-IP phone probe is now a separate explicit UNVERIFIED diagnostic state, not proof of VPN forwarding. Connect one device only after MANUAL_READY or MANUAL_CLIENT_TEST_UNVERIFIED, use non-sensitive tests, compare external client IP to direct operator IP. A failed upstream guard still aborts. A closed session only proves cleanup, not client forwarding. Report stage/error codes and distinguish core completion from upstream selection. Isolated automated experiment and production gate unchanged.
