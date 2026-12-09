#!/bin/bash
set -euo pipefail
# Run inside this node's network namespace only.
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
sysctl -qw net.ipv4.fib_multipath_hash_policy=1
sysctl -qw net.ipv4.ip_forward=1
ip addr add 10.255.0.11/32 dev lo
ip link add OOB type vrf table 1090
ip link set OOB up
ip route add table 1090 unreachable default metric 4278198272
ip link set oob0 master OOB
ip addr add 172.29.99.11/24 dev oob0
ip link set oob0 up
ip link set eth1 mtu 9216 up
ip addr add 10.0.0.1/31 dev eth1
ip link set eth2 mtu 9216 up
ip addr add 10.0.0.9/31 dev eth2
ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0 stp_state 0 mcast_snooping 0
ip link set br0 address 02:26:cc:00:00:0b mtu 9000 up
ip link add RED type vrf table 1001
ip link set RED up
ip route add table 1001 unreachable default metric 4278198272
ip link add vx50001 type vxlan id 50001 local 10.255.0.11 dstport 4789 nolearning tos inherit ttl 64
ip link set vx50001 mtu 9000 addrgenmode none
ip link set vx50001 master br0
bridge vlan add dev vx50001 vid 901 pvid untagged
bridge link set dev vx50001 learning off neigh_suppress off
# Bypass the tunnel dst cache so each outer flow reaches the L4 FIB hash.
tc qdisc add dev vx50001 clsact
tc filter add dev vx50001 egress matchall action skbedit mark 0x100/0x100
ip link set vx50001 up
bridge vlan add vid 901 dev br0 self
ip link add link br0 name vlan901 type vlan id 901
ip link set vlan901 master RED
ip link set vlan901 address 02:26:bb:00:01:0b mtu 9000 addrgenmode none
ip link set vlan901 up
# This SVI MAC belongs to this bridge. Never seed a remote or server MAC.
bridge fdb replace 02:26:bb:00:01:0b dev br0 self local vlan 901
ip link add BLUE type vrf table 1002
ip link set BLUE up
ip route add table 1002 unreachable default metric 4278198272
ip link add vx50002 type vxlan id 50002 local 10.255.0.11 dstport 4789 nolearning tos inherit ttl 64
ip link set vx50002 mtu 9000 addrgenmode none
ip link set vx50002 master br0
bridge vlan add dev vx50002 vid 902 pvid untagged
bridge link set dev vx50002 learning off neigh_suppress off
# Bypass the tunnel dst cache so each outer flow reaches the L4 FIB hash.
tc qdisc add dev vx50002 clsact
tc filter add dev vx50002 egress matchall action skbedit mark 0x100/0x100
ip link set vx50002 up
bridge vlan add vid 902 dev br0 self
ip link add link br0 name vlan902 type vlan id 902
ip link set vlan902 master BLUE
ip link set vlan902 address 02:26:bb:00:02:0b mtu 9000 addrgenmode none
ip link set vlan902 up
# This SVI MAC belongs to this bridge. Never seed a remote or server MAC.
bridge fdb replace 02:26:bb:00:02:0b dev br0 self local vlan 902
ip link add vx10110 type vxlan id 10110 local 10.255.0.11 dstport 4789 nolearning tos inherit ttl 64
ip link set vx10110 mtu 9000 addrgenmode none
ip link set vx10110 master br0
bridge vlan add dev vx10110 vid 110 pvid untagged
bridge link set dev vx10110 learning off neigh_suppress on
# Bypass the tunnel dst cache so each outer flow reaches the L4 FIB hash.
tc qdisc add dev vx10110 clsact
tc filter add dev vx10110 egress matchall action skbedit mark 0x100/0x100
ip link set vx10110 up
bridge vlan add vid 110 dev br0 self
ip link add link br0 name vlan110 type vlan id 110
ip link set vlan110 master RED
ip link set vlan110 address 02:26:aa:00:00:6e mtu 9000 addrgenmode none
ip link set vlan110 up
# This SVI MAC belongs to this bridge. Never seed a remote or server MAC.
bridge fdb replace 02:26:aa:00:00:6e dev br0 self local vlan 110
ip address add 10.10.10.1/24 dev vlan110
ip link add bond1 type bond mode 802.3ad miimon 100 lacp_rate fast min_links 1 xmit_hash_policy layer3+4
ip link set bond1 address 02:26:ab:00:00:0b mtu 9000
ip link set bond1 type bond ad_actor_system 02:aa:00:00:00:01
ip link set eth3 down
ip link set eth3 mtu 9000 master bond1
ip link set eth3 up
ip link set bond1 up
ip link set bond1 master br0
bridge vlan add dev bond1 vid 110 pvid untagged
ip link set bond1 up
ip link set eth4 master br0
bridge vlan add dev eth4 vid 110
ip link set eth4 up
ip link add vx10210 type vxlan id 10210 local 10.255.0.11 dstport 4789 nolearning tos inherit ttl 64
ip link set vx10210 mtu 9000 addrgenmode none
ip link set vx10210 master br0
bridge vlan add dev vx10210 vid 210 pvid untagged
bridge link set dev vx10210 learning off neigh_suppress on
# Bypass the tunnel dst cache so each outer flow reaches the L4 FIB hash.
tc qdisc add dev vx10210 clsact
tc filter add dev vx10210 egress matchall action skbedit mark 0x100/0x100
ip link set vx10210 up
bridge vlan add vid 210 dev br0 self
ip link add link br0 name vlan210 type vlan id 210
ip link set vlan210 master BLUE
ip link set vlan210 address 02:26:aa:00:00:d2 mtu 9000 addrgenmode none
ip link set vlan210 up
# This SVI MAC belongs to this bridge. Never seed a remote or server MAC.
bridge fdb replace 02:26:aa:00:00:d2 dev br0 self local vlan 210
ip address add 10.10.10.1/24 dev vlan210
ip link set eth5 master br0
bridge vlan add dev eth5 vid 210 pvid untagged
ip link set eth5 up
# Outer VXLAN only. Unclassified traffic bypasses this lab shaper.
tc qdisc add dev eth1 root handle 1: htb
tc class add dev eth1 parent 1: classid 1:1 htb rate 20mbit ceil 20mbit burst 16k cburst 16k
tc class add dev eth1 parent 1:1 classid 1:10 htb rate 4mbit ceil 20mbit prio 0 burst 8k cburst 8k quantum 1500
tc qdisc add dev eth1 parent 1:10 handle 10: pfifo limit 32
tc filter add dev eth1 parent 1: protocol ip pref 10 flower ip_proto udp dst_port 4789 ip_tos 0xb8/0xfc classid 1:10 action pass
tc class add dev eth1 parent 1:1 classid 1:20 htb rate 4mbit ceil 20mbit prio 2 burst 8k cburst 8k quantum 1500
tc qdisc add dev eth1 parent 1:20 handle 20: pfifo limit 32
tc filter add dev eth1 parent 1: protocol ip pref 20 flower ip_proto udp dst_port 4789 ip_tos 0x00/0xfc classid 1:20 action pass
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done
