#!/bin/bash
set -euo pipefail
# Run inside this node's network namespace only.
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip link set eth1 up
ip addr add 198.51.100.2/30 dev eth1
ip route add 10.10.0.0/16 via 198.51.100.1
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done
