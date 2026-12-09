#!/bin/bash
set -euo pipefail
# Run inside this node's network namespace only.
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip link add mgmt type bridge
ip link set mgmt up
ip addr add 172.29.99.254/24 dev mgmt
ip link set eth1 master mgmt up
ip link set eth2 master mgmt up
ip link set eth3 master mgmt up
ip link set eth4 master mgmt up
ip link set eth5 master mgmt up
ip link set eth6 master mgmt up
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done
