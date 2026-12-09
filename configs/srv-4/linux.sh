#!/bin/bash
set -euo pipefail
# Run inside this node's network namespace only.
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip link set eth1 address 02:26:00:00:00:04 up
ip link add link eth1 name eth1.110 type vlan id 110 egress-qos-map 0:0 6:5
ip link set eth1.110 mtu 9000 up
tc qdisc add dev eth1.110 clsact
tc filter add dev eth1.110 egress pref 10 protocol ip flower ip_proto udp dst_port 46000 action pedit ex munge ip dsfield set 0xb8 retain 0xfc pipe action csum ip4h pipe action skbedit priority 6 mark 6
tc filter add dev eth1.110 egress pref 20 protocol ip flower ip_proto udp dst_port 46001 action pedit ex munge ip dsfield set 0 retain 0xfc pipe action csum ip4h pipe action skbedit priority 0 mark 1
ip addr add 10.10.10.14/24 dev eth1.110
ip route add default via 10.10.10.1
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done
