#!/bin/sh
# DHCP callback for dedicated iglaqa namespace. Does not touch host DNS.
set -eu
[ "$(ip netns identify $$)" = "iglaqa" ] || exit 1
case "$reason" in
 BOUND|RENEW|REBIND|REBOOT)
  prefix=$(python3 -c 'import ipaddress,sys;print(ipaddress.IPv4Network("0.0.0.0/"+sys.argv[1]).prefixlen)' "$new_subnet_mask")
  ip -4 addr replace "$new_ip_address/$prefix" dev "$interface"
  set -- $new_routers
  ip -4 route replace default via "$1" dev "$interface"
  ;;
 EXPIRE|FAIL|RELEASE|STOP) ip -4 addr flush dev "$interface" scope global;;
esac
