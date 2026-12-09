#!/bin/bash
set -euo pipefail
# Run inside this node's network namespace only.
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
sysctl -qw net.ipv4.fib_multipath_hash_policy=1
sysctl -qw net.ipv4.ip_forward=1
ip addr add 10.255.0.14/32 dev lo
ip link add OOB type vrf table 1090
ip link set OOB up
ip route add table 1090 unreachable default metric 4278198272
ip link set oob0 master OOB
ip addr add 172.29.99.14/24 dev oob0
ip link set oob0 up
ip link set eth1 mtu 9216 up
ip addr add 10.0.0.7/31 dev eth1
ip link set eth2 mtu 9216 up
ip addr add 10.0.0.15/31 dev eth2
ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0 stp_state 0 mcast_snooping 0
ip link set br0 address 02:26:cc:00:00:0e mtu 9000 up
ip link add RED type vrf table 1001
ip link set RED up
ip route add table 1001 unreachable default metric 4278198272
ip link add vx50001 type vxlan id 50001 local 10.255.0.14 dstport 4789 nolearning tos inherit ttl 64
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
ip link set vlan901 address 02:26:bb:00:01:0e mtu 9000 addrgenmode none
ip link set vlan901 up
# This SVI MAC belongs to this bridge. Never seed a remote or server MAC.
bridge fdb replace 02:26:bb:00:01:0e dev br0 self local vlan 901
ip link add BLUE type vrf table 1002
ip link set BLUE up
ip route add table 1002 unreachable default metric 4278198272
ip link add vx50002 type vxlan id 50002 local 10.255.0.14 dstport 4789 nolearning tos inherit ttl 64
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
ip link set vlan902 address 02:26:bb:00:02:0e mtu 9000 addrgenmode none
ip link set vlan902 up
# This SVI MAC belongs to this bridge. Never seed a remote or server MAC.
bridge fdb replace 02:26:bb:00:02:0e dev br0 self local vlan 902
ip link add SYNC type vrf table 1099
ip link set SYNC up
ip route add table 1099 unreachable default metric 4278198272
ip link set peer0 mtu 9216 up
ip link add link peer0 name sync0 type vlan id 4094
ip link set sync0 master SYNC
ip addr add 169.254.44.1/31 dev sync0
ip link set sync0 up
ip addr add 192.0.2.104/32 dev sync0
# Separate local broadcast domain with no VXLAN mapping.
ip link add vlan220 type bridge stp_state 0 mcast_snooping 0
ip link set vlan220 master BLUE
ip link set vlan220 address 02:26:aa:00:00:dc mtu 9000 addrgenmode none
ip addr add 10.10.20.1/24 dev vlan220
ip link set vlan220 up
ip link add link peer0 name peer220 type vlan id 220
ip link set peer220 mtu 9000 master vlan220
bridge link set dev peer220 learning off flood off isolated on
ip link set peer220 up
ip link add vx10120 type vxlan id 10120 local 10.255.0.14 dstport 4789 nolearning tos inherit ttl 64
ip link set vx10120 mtu 9000 addrgenmode none
ip link set vx10120 master br0
bridge vlan add dev vx10120 vid 120 pvid untagged
bridge link set dev vx10120 learning off neigh_suppress on
# Bypass the tunnel dst cache so each outer flow reaches the L4 FIB hash.
tc qdisc add dev vx10120 clsact
tc filter add dev vx10120 egress matchall action skbedit mark 0x100/0x100
ip link set vx10120 up
bridge vlan add vid 120 dev br0 self
ip link add link br0 name vlan120 type vlan id 120
ip link set vlan120 master RED
ip link set vlan120 address 02:26:aa:00:00:78 mtu 9000 addrgenmode none
ip link set vlan120 up
# This SVI MAC belongs to this bridge. Never seed a remote or server MAC.
bridge fdb replace 02:26:aa:00:00:78 dev br0 self local vlan 120
ip address add 10.10.20.1/24 dev vlan120
ip link set eth4 master br0
bridge vlan add dev eth4 vid 120 pvid untagged
ip link set eth4 up
ip link add bond7 type bond mode 802.3ad miimon 100 lacp_rate fast min_links 1 xmit_hash_policy layer3+4
ip link set bond7 address 02:26:ab:00:00:0e mtu 9000
ip link set bond7 type bond ad_actor_system 02:aa:00:00:00:07
ip link add reserve1 type veth peer name unused1
ip link set reserve1 master bond7
ip link set eth3 down
ip link set eth3 mtu 9000 master bond7
ip link set eth3 up
ip link del reserve1
ip link set bond7 up
ip link add link bond7 name state7 type vlan id 4093
ip link set state7 master SYNC
ip addr add 192.0.2.14/32 dev state7
ip link set state7 up
ip link set bond7 master vlan220
bridge link set dev bond7 isolated on
# Copy real gateway ARP replies. Mark reinjected frames to prevent a reflection loop.
tc qdisc add dev bond7 clsact
tc qdisc add dev peer220 clsact
tc filter add dev bond7 ingress protocol all pref 1 handle 0x77 fw action pass
tc filter add dev peer220 ingress protocol arp pref 10 flower arp_op reply arp_tip 10.10.20.1 action skbedit mark 0x77 pipe action mirred ingress redirect dev bond7
tc filter add dev bond7 ingress protocol arp pref 10 flower arp_op reply arp_tip 10.10.20.1 action mirred egress mirror dev peer220
# Secondary starts fenced until the primary heartbeat arrives.
ip link set eth3 down
ip link set vlan220 down
ip link add vx10230 type vxlan id 10230 local 10.255.0.14 dstport 4789 nolearning tos inherit ttl 64
ip link set vx10230 mtu 9000 addrgenmode none
ip link set vx10230 master br0
bridge vlan add dev vx10230 vid 230 pvid untagged
bridge link set dev vx10230 learning off neigh_suppress on
# Bypass the tunnel dst cache so each outer flow reaches the L4 FIB hash.
tc qdisc add dev vx10230 clsact
tc filter add dev vx10230 egress matchall action skbedit mark 0x100/0x100
ip link set vx10230 up
bridge vlan add vid 230 dev br0 self
ip link add link br0 name vlan230 type vlan id 230
ip link set vlan230 master BLUE
ip link set vlan230 address 02:26:aa:00:00:e6 mtu 9000 addrgenmode none
ip link set vlan230 up
# This SVI MAC belongs to this bridge. Never seed a remote or server MAC.
bridge fdb replace 02:26:aa:00:00:e6 dev br0 self local vlan 230
ip address add 10.10.30.1/24 dev vlan230
ip link set eth5 master br0
bridge vlan add dev eth5 vid 230 pvid untagged
ip link set eth5 up
ip link set edge0 master RED
ip addr add 198.51.100.1/30 dev edge0
ip link set edge0 up
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done
