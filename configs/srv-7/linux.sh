#!/bin/bash
set -euo pipefail
# Run inside this node's network namespace only.
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast min_links 1 xmit_hash_policy layer3+4
ip link set bond0 address 02:26:00:00:00:07 mtu 9000
ip link set bond0 type bond coupled_control off
ip link set eth1 down
ip link set eth1 mtu 9000 master bond0
ip link set eth1 up
ip link set eth2 down
ip link set eth2 mtu 9000 master bond0
ip link set eth2 up
ip link set bond0 up
ip addr add 10.10.20.17/24 dev bond0
ip route add default via 10.10.20.1
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done
