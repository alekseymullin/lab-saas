#!/usr/bin/env python3
"""Render final files. Python 3.10+, standard library only."""
import argparse
import json
from pathlib import Path
from inventory import (LAB, IMAGE, SPINES, LEAVES, ROUTERS, NUM, LO, OOB, AS, VRFS,
                       SERVICES, HOSTS, NODES, IP, MAC, ES_MAC, MC_MAC, LINKS,
                       uplinks, access, gateway_mac, HASH_POLICY, SECOND_PORT, QOS, QOS_CLASSES, TUNNEL_MARK)

ROOT = Path(__file__).resolve().parent


def topology():
    # JSON scalars/arrays use YAML flow syntax. Avoid a dependency on PyYAML.
    lines = [f"name: {LAB}", "mgmt:", "  skip-when-unused: true", "  external-access: false",
             "topology:", "  defaults:", "    kind: linux", f"    image: {IMAGE}",
             "    network-mode: none", "    cmd: sleep 2147483647", "  nodes:"]
    for n in NODES:
        lines += [f"    {n}:", f"      labels: {{saas.owner: {LAB}}}"]
    lines.append("  links:")
    for a, b, mtu in LINKS:
        lines += ["    - endpoints: " + json.dumps([a, b]), f"      mtu: {mtu}"]
    return lines


def frr(n):
    leaf = n in LEAVES
    mh = n in LEAVES[:2]
    peers = SPINES if leaf else LEAVES
    a = ["frr defaults datacenter", f"hostname {n}", "service integrated-vtysh-config",
         "log stdout informational", "!", "vrf OOB", "exit-vrf", "!"]
    if leaf:
        for vrf, (_, vni, _) in VRFS.items():
            a += [f"vrf {vrf}", f" vni {vni}", "exit-vrf", "!"]
    if mh:
        a += ["evpn mh startup-delay 12", "!", "interface bond1", " evpn mh es-id 1",
              f" evpn mh es-sys-mac {ES_MAC}",
              f" evpn mh es-df-pref {500 if n == 'leaf-1' else 100}", "exit", "!"]
        for dev, *_ in uplinks(n):
            a += [f"interface {dev}", " evpn mh uplink", "exit", "!"]
    # RRs and leaves only exchange loopbacks on fabric links.
    a += ["ip prefix-list FABRIC seq 10 permit 10.255.0.0/24 ge 32",
          f"ip prefix-list ORIGIN seq 10 permit {LO[n]}/32", "!",
          "router bgp 65000", f" bgp router-id {LO[n]}", " no bgp default ipv4-unicast",
          " bgp bestpath as-path multipath-relax", " timers bgp 3 9"]
    for _, _, p, y in uplinks(n):
        a += [f" neighbor {y} remote-as {AS[p]}",
              f" neighbor {y} local-as {AS[n]} no-prepend replace-as"]
    for p in peers:
        a += [f" neighbor {LO[p]} remote-as 65000", f" neighbor {LO[p]} update-source lo"]
    a += [" address-family ipv4 unicast", f"  network {LO[n]}/32", "  maximum-paths 2"]
    for _, _, p, y in uplinks(n):
        a += [f"  neighbor {y} activate",
              f"  neighbor {y} prefix-list {'FABRIC' if leaf else 'FROM-' + p.upper()} in",
              f"  neighbor {y} prefix-list {'ORIGIN' if leaf else 'FABRIC'} out"]
    a += [" exit-address-family", " address-family l2vpn evpn"]
    for p in peers:
        a += [f"  neighbor {LO[p]} activate"]
        if not leaf:
            a += [f"  neighbor {LO[p]} route-reflector-client"]
    if leaf:
        a += ["  advertise-all-vni"]
        for v in sorted({v for v, _, _ in access(n)}):
            vni = SERVICES[v][2]
            if vni:
                a += [f"  vni {vni}", f"   rd {LO[n]}:{vni}",
                      f"   route-target both 65000:{vni}", "  exit-vni"]
    a += [" exit-address-family", "exit", "!"]
    if not leaf:
        for p in LEAVES:
            a += [f"ip prefix-list FROM-{p.upper()} seq 10 permit {LO[p]}/32"]
    else:
        for vrf, (_, vni, _) in VRFS.items():
            subnets = sorted({f"10.10.{SERVICES[v][1]}.0/24" for v, _, _ in access(n)
                              if SERVICES[v][0] == vrf})
            if vrf == "RED" and n == "leaf-4":
                subnets.append("198.51.100.0/30")
            if subnets:
                a += [f"ip prefix-list PL-{vrf} seq {i*10} permit {s}" for i, s in enumerate(subnets, 1)]
                a += [f"route-map EXPORT-{vrf} permit 10", f" match ip address prefix-list PL-{vrf}", "exit", "!"]
            a += [f"router bgp 65000 vrf {vrf}", f" bgp router-id {LO[n]}", " address-family ipv4 unicast",
                  "  maximum-paths ibgp 2"]
            if subnets:
                a += [f"  redistribute connected route-map EXPORT-{vrf}"]
            a += [" exit-address-family", " address-family l2vpn evpn",
                  f"  rd {LO[n]}:{vni}", f"  route-target both 65000:{vni}",
                  "  advertise ipv4 unicast", " exit-address-family", "exit", "!"]
    if n in LEAVES[2:]:
        idx = LEAVES.index(n) - 2
        # The /32 is a live marker on the local LACP bond. No tenant traffic in SYNC.
        a += ["vrf SYNC", "exit-vrf", "!", "ip prefix-list STATUS seq 10 permit 192.0.2.0/24 ge 32",
              "route-map STATUS permit 10", " match ip address prefix-list STATUS", "exit",
              "router bgp 65000 vrf SYNC", f" bgp router-id {LO[n]}", " timers bgp 1 3",
              f" neighbor 169.254.44.{1-idx} remote-as 65000", " address-family ipv4 unicast",
              f"  neighbor 169.254.44.{1-idx} activate", "  redistribute connected route-map STATUS",
              " exit-address-family", "exit", "!"]
    return a + ["end"]


def bond(dev, ports, mac, actor=None, second=False):
    a = [f"ip link add {dev} type bond mode 802.3ad miimon 100 lacp_rate fast min_links 1 xmit_hash_policy layer3+4",
         f"ip link set {dev} address {mac} mtu 9000"]
    if actor:
        a += [f"ip link set {dev} type bond ad_actor_system {actor}"]
    else:
        # A server must not distribute to a synchronized partner until it collects.
        a += [f"ip link set {dev} type bond coupled_control off"]
    if second:
        # Linux 6.12 assigns the next slave ID at enslavement. Reserve #1 only
        # while adding the real member. The unconnected veth never carries traffic.
        a += ["ip link add reserve1 type veth peer name unused1", f"ip link set reserve1 master {dev}"]
    for p in ports:
        a += [f"ip link set {p} down", f"ip link set {p} mtu 9000 master {dev}", f"ip link set {p} up"]
    if second:
        a += ["ip link del reserve1"]
    return a + [f"ip link set {dev} up"]


def vrfdev(name, table):
    return [f"ip link add {name} type vrf table {table}", f"ip link set {name} up",
            f"ip route add table {table} unreachable default metric 4278198272"]


def svi(v, vrf, mac, addr=None):
    a = [f"bridge vlan add vid {v} dev br0 self", f"ip link add link br0 name vlan{v} type vlan id {v}",
         f"ip link set vlan{v} master {vrf}", f"ip link set vlan{v} address {mac} mtu 9000 addrgenmode none",
         f"ip link set vlan{v} up",
         "# This SVI MAC belongs to this bridge. Never seed a remote or server MAC.",
         f"bridge fdb replace {mac} dev br0 self local vlan {v}"]
    return a + ([f"ip address add {addr} dev vlan{v}"] if addr else [])


def vx(n, v, vni):
    d = f"vx{vni}"
    return [f"ip link add {d} type vxlan id {vni} local {LO[n]} dstport 4789 nolearning tos inherit ttl 64",
            f"ip link set {d} mtu 9000 addrgenmode none", f"ip link set {d} master br0",
            f"bridge vlan add dev {d} vid {v} pvid untagged",
            f"bridge link set dev {d} learning off neigh_suppress {'on' if v < 900 else 'off'}",
            "# Bypass the tunnel dst cache so each outer flow reaches the L4 FIB hash.",
            f"tc qdisc add dev {d} clsact",
            f"tc filter add dev {d} egress matchall action skbedit mark {TUNNEL_MARK}",
            f"ip link set {d} up"]


def leaf_linux(n):
    a = ["ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0 stp_state 0 mcast_snooping 0",
         f"ip link set br0 address 02:26:cc:00:00:{NUM[n]:02x} mtu 9000 up"]
    for vrf, (table, vni, v) in VRFS.items():
        a += vrfdev(vrf, table) + vx(n, v, vni)
        a += svi(v, vrf, f"02:26:bb:00:{v-900:02x}:{NUM[n]:02x}")
    if n in LEAVES[2:]:
        i = LEAVES.index(n) - 2
        a += vrfdev("SYNC", 1099)
        a += ["ip link set peer0 mtu 9216 up",
              "ip link add link peer0 name sync0 type vlan id 4094", "ip link set sync0 master SYNC",
              f"ip addr add 169.254.44.{i}/31 dev sync0", "ip link set sync0 up",
              f"ip addr add 192.0.2.{103+i}/32 dev sync0",
              "# Separate local broadcast domain with no VXLAN mapping.",
              "ip link add vlan220 type bridge stp_state 0 mcast_snooping 0",
              "ip link set vlan220 master BLUE",
              f"ip link set vlan220 address {gateway_mac(220)} mtu 9000 addrgenmode none",
              "ip addr add 10.10.20.1/24 dev vlan220", "ip link set vlan220 up",
              "ip link add link peer0 name peer220 type vlan id 220",
              "ip link set peer220 mtu 9000 master vlan220",
              "bridge link set dev peer220 learning off flood off isolated on", "ip link set peer220 up"]
    seen = set()
    for v, p, h in access(n):
        t, subnet, vni = SERVICES[v]
        if v not in seen and v != 220:
            if vni:
                a += vx(n, v, vni)
            a += svi(v, t, gateway_mac(v), f"10.10.{subnet}.1/24")
            seen.add(v)
        port = p
        if h in ("srv-1", "srv-7"):
            port = "bond" + h[-1]
            a += bond(port, [p], f"02:26:ab:00:00:{NUM[n]:02x}", ES_MAC if v == 110 else MC_MAC, n in SECOND_PORT)
            if v == 220:
                a += ["ip link add link bond7 name state7 type vlan id 4093", "ip link set state7 master SYNC",
                      f"ip addr add 192.0.2.{NUM[n]}/32 dev state7", "ip link set state7 up"]
        if v == 220:
            a += ["ip link set bond7 master vlan220"]
        else:
            a += [f"ip link set {port} master br0", f"bridge vlan add dev {port} vid {v}" +
                  ("" if h == "srv-4" else " pvid untagged"), f"ip link set {port} up"]
        if v == 220:
            a += ["bridge link set dev bond7 isolated on",
                  "# Copy real gateway ARP replies. Mark reinjected frames to prevent a reflection loop.",
                  "tc qdisc add dev bond7 clsact", "tc qdisc add dev peer220 clsact",
                  "tc filter add dev bond7 ingress protocol all pref 1 handle 0x77 fw action pass",
                  "tc filter add dev peer220 ingress protocol arp pref 10 flower arp_op reply arp_tip 10.10.20.1 action skbedit mark 0x77 pipe action mirred ingress redirect dev bond7",
                  "tc filter add dev bond7 ingress protocol arp pref 10 flower arp_op reply arp_tip 10.10.20.1 action mirred egress mirror dev peer220"]
            if n == "leaf-4":
                a += ["# Secondary starts fenced until the primary heartbeat arrives.",
                      "ip link set eth3 down", "ip link set vlan220 down"]
    if n == "leaf-4":
        a += ["ip link set edge0 master RED", "ip addr add 198.51.100.1/30 dev edge0", "ip link set edge0 up"]
    return a


def qos():
    return [
        "ip link add link eth1 name eth1.110 type vlan id 110 egress-qos-map 0:0 6:5",
        "ip link set eth1.110 mtu 9000 up",
        "tc qdisc add dev eth1.110 clsact",
        "tc filter add dev eth1.110 egress pref 10 protocol ip flower ip_proto udp dst_port 46000 action pedit ex munge ip dsfield set 0xb8 retain 0xfc pipe action csum ip4h pipe action skbedit priority 6 mark 6",
        "tc filter add dev eth1.110 egress pref 20 protocol ip flower ip_proto udp dst_port 46001 action pedit ex munge ip dsfield set 0 retain 0xfc pipe action csum ip4h pipe action skbedit priority 0 mark 1",
    ]


def htb_class(handle, prio, operation="add"):
    return (f"tc class {operation} dev {QOS[1]} parent 1:1 classid {handle} htb "
            f"rate 4mbit ceil 20mbit prio {prio} burst 8k cburst 8k quantum 1500")


def fabric_qos():
    d = QOS[1]
    a = ["# Outer VXLAN only. Unclassified traffic bypasses this lab shaper.",
         f"tc qdisc add dev {d} root handle 1: htb",
         f"tc class add dev {d} parent 1: classid 1:1 htb rate 20mbit ceil 20mbit burst 16k cburst 16k"]
    for handle, tos, prio in QOS_CLASSES:
        minor = handle.split(":")[1]
        a += [htb_class(handle, prio),
              f"tc qdisc add dev {d} parent {handle} handle {minor}: pfifo limit 32",
              f"tc filter add dev {d} parent 1: protocol ip pref {minor} flower "
              f"ip_proto udp dst_port 4789 ip_tos {tos}/0xfc classid {handle} action pass"]
    return a


def linux(n):
    a = ["#!/bin/bash", "set -euo pipefail", "# Run inside this node's network namespace only.",
         'test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"',
         "ip link set lo up", "sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0"]
    if n in ROUTERS:
        a += [f"sysctl -qw net.ipv4.fib_multipath_hash_policy={HASH_POLICY}"]
        a += ["sysctl -qw net.ipv4.ip_forward=1", f"ip addr add {LO[n]}/32 dev lo"] + vrfdev("OOB", 1090)
        a += ["ip link set oob0 master OOB", f"ip addr add {OOB[n]}/24 dev oob0", "ip link set oob0 up"]
        for d, ip, _, _ in uplinks(n):
            a += [f"ip link set {d} mtu 9216 up", f"ip addr add {ip}/31 dev {d}"]
        if n in LEAVES:
            a += leaf_linux(n)
        if n == QOS[0]:
            a += fabric_qos()
    elif n == "ops":
        a += ["ip link add mgmt type bridge", "ip link set mgmt up", "ip addr add 172.29.99.254/24 dev mgmt"]
        a += [f"ip link set eth{i} master mgmt up" for i in range(1, 7)]
    elif n == "outside":
        a += ["ip link set eth1 up", "ip addr add 198.51.100.2/30 dev eth1",
              "ip route add 10.10.0.0/16 via 198.51.100.1"]
    else:
        v, _, ps = HOSTS[n]
        if len(ps) == 2:
            d = "bond0"
            a += bond(d, ["eth1", "eth2"], MAC[n])
        else:
            d = "eth1"
            a += [f"ip link set {d} address {MAC[n]} up"]
            if n == "srv-4":
                a += qos()
                d = "eth1.110"
        a += [f"ip addr add {IP[n]}/24 dev {d}", f"ip route add default via 10.10.{SERVICES[v][1]}.1"]
    a += ["for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > \"$f\"; done"]
    return a


def render():
    files = {"fabric.clab.yml": topology()}
    for n in NODES:
        files[f"configs/{n}/linux.sh"] = linux(n)
        if n in ROUTERS:
            files[f"configs/{n}/frr.conf"] = frr(n)
            files[f"configs/{n}/daemons"] = [
                "zebra=yes", "bgpd=yes", "staticd=yes", "vtysh_enable=yes",
                'zebra_options=" -A 127.0.0.1 -s 90000000"', 'bgpd_options=" -A 127.0.0.1"',
                'staticd_options=" -A 127.0.0.1"']
    return {f: "\n".join(lines)+"\n" for f, lines in files.items()}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--check", action="store_true")
    check = p.parse_args().check
    for name, data in render().items():
        path = ROOT / name
        if check:
            if not path.exists() or path.read_bytes() != data.encode():
                raise SystemExit(f"Out of date: {path}")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data.encode())
    print(f"{len(NODES)} nodes, {len(LINKS)} links, {len(render())} files")
