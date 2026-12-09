#!/bin/bash
set -euo pipefail
# Run inside this node's network namespace only.
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
sysctl -qw net.ipv4.fib_multipath_hash_policy=1
sysctl -qw net.ipv4.ip_forward=1
ip addr add 10.255.0.2/32 dev lo
ip link add OOB type vrf table 1090
ip link set OOB up
ip route add table 1090 unreachable default metric 4278198272
ip link set oob0 master OOB
ip addr add 172.29.99.2/24 dev oob0
ip link set oob0 up
ip link set eth1 mtu 9216 up
ip addr add 10.0.0.8/31 dev eth1
ip link set eth2 mtu 9216 up
ip addr add 10.0.0.10/31 dev eth2
ip link set eth3 mtu 9216 up
ip addr add 10.0.0.12/31 dev eth3
ip link set eth4 mtu 9216 up
ip addr add 10.0.0.14/31 dev eth4
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done
