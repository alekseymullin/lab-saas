"""Wire measurements shared by the baseline and final acceptance (Linux amd64)."""
import contextlib
import json
import os
import re
import socket
import struct
import time

from inventory import IP, LO, ROUTERS, MAC, ES_MAC, MC_MAC
from lab import ns
from traffic import network, wire, udp, frames, payload, counts, SOL_PACKET


def drops(s):
    if s.family == socket.AF_PACKET:
        # PACKET_STATISTICS resets on read. Read once, after draining the socket.
        return struct.unpack("=II", s.getsockopt(SOL_PACKET, 6, 8))[1]
    inode = str(os.fstat(s.fileno()).st_ino)
    with open("/proc/thread-self/net/udp") as f:
        for line in f:
            row = line.split()
            if row[9] == inode:
                return int(row[-1])
    raise RuntimeError(f"No UDP stats for inode {inode}")


def checked(captures, receivers=()):
    stats = {label: drops(s) for label, s in captures.items()}
    for node, s in receivers:
        with network(node):
            stats[f"{node}:{s.getsockname()[1]}"] = drops(s)
    if any(stats.values()):
        raise RuntimeError(f"Capture/socket drops: {stats}")
    return stats


def decode(raw):
    # IPv4 without options on both layers, VXLAN I flag, inner Ethernet + IPv4.
    if (len(raw) < 92 or raw[12:15] != b"\x08\x00\x45" or raw[23] != 17
            or raw[36:38] != b"\x12\xb5" or not raw[42] & 8
            or raw[62:65] != b"\x08\x00\x45" or raw[73] != 17):
        raise ValueError("Unexpected packet layout")
    ip = lambda pos: socket.inet_ntoa(raw[pos:pos+4])
    return dict(src=ip(26), dst=ip(30), sport=int.from_bytes(raw[34:36], "big"),
                vni=int.from_bytes(raw[46:49], "big"), dscp=raw[15] >> 2,
                inner_src=ip(76), inner_dst=ip(80), inner_ttl=raw[72],
                inner_dmac=raw[50:56].hex(":"), inner_sport=int.from_bytes(raw[84:86], "big"),
                inner_dport=int.from_bytes(raw[86:88], "big"))


def ecmp(n=128):
    src, dst = "srv-2", "srv-3"
    policies = {r: int(ns(r, "sysctl", "-n", "net.ipv4.fib_multipath_hash_policy")) for r in ROUTERS}
    ns(src, "ping", "-c", 2, "-W", 1, IP[dst])
    time.sleep(1)
    key = b"ECMP" + os.urandom(8)
    with contextlib.ExitStack() as stack:
        # Independently observe leaf egress and the corresponding spine ingress.
        taps = {f"{r}/{d}": stack.enter_context(wire(r, d))
                for r, d in (("leaf-3", "eth1"), ("leaf-3", "eth2"),
                             ("spine-1", "eth3"), ("spine-2", "eth3"))}
        sink = stack.enter_context(udp(dst, 49200))
        for i in range(n):
            with udp(src, 32000+i) as tx:
                tx.sendto(payload(key, i), (IP[dst], 49200))
            time.sleep(.002)
        time.sleep(.15)
        app = []
        while True:
            try:
                data = sink.recv(2048)
            except BlockingIOError:
                break
            if data.startswith(key):
                app.append(struct.unpack_from("!I", data, len(key))[0])
        paths = {}
        for label, cap in taps.items():
            seen = []
            for seq, raw, _, pt in frames(cap, key, True):
                h = decode(raw)
                if ((pt == socket.PACKET_OUTGOING) != label.startswith("leaf")
                    or (h["src"], h["dst"], h["vni"], h["inner_src"], h["inner_dst"],
                        h["inner_sport"], h["inner_dport"]) !=
                       (LO["leaf-3"], LO["leaf-4"], 50001, IP[src], IP[dst], 32000+seq, 49200)):
                    raise RuntimeError(f"Unexpected flow {label}: {h}")
                seen.append([seq, h["sport"]])
            paths[label] = sorted(seen)
        stats = checked(taps, [(dst, sink)])
    a, b, c, d = paths.values()
    return dict(policy=policies, src=IP[src], dst=IP[dst], vni=50001, sport_base=32000,
                dport=49200, seq_outer_sport=paths, distribution=[len(a), len(b)],
                outer_ports=len({p for _, p in a+b}), paired=(a == c and b == d),
                wire=counts([i for i, _ in a+b], n), application=counts(app, n), drops=stats)


def tlv(raw, pos, typ):
    kind, length, priority, mac, key, pp, pn, state = struct.unpack_from("!BBH6sHHHB", raw, pos)
    if (kind, length) != (typ, 20):
        raise ValueError("Invalid LACP TLV")
    return dict(system_priority=priority, system=mac.hex(":"), key=key, port_priority=pp,
                number=pn, state=state, sync=bool(state & 8), collecting=bool(state & 16),
                distributing=bool(state & 32))


def lacpdu(node):
    with contextlib.ExitStack() as stack:
        taps = {d: stack.enter_context(wire(node, d)) for d in ("eth1", "eth2")}
        packets = {d: {} for d in taps}
        end = time.monotonic() + 4
        while time.monotonic() < end and any(len(p) < 2 for p in packets.values()):
            time.sleep(.08)
            for d, s in taps.items():
                while True:
                    try:
                        data, sa = s.recvfrom(2048)
                    except BlockingIOError:
                        break
                    if data[12:16] == b"\x88\x09\x01\x01":
                        direction = "server" if sa[2] == socket.PACKET_OUTGOING else "pe"
                        packets[d][direction] = dict(actor=tlv(data, 16, 1), partner=tlv(data, 36, 2),
                                                     frame_hex=data.hex())
        stats = checked(taps)
    info = ns(node, "cat", "/proc/net/bonding/bond0")
    agg = re.findall(r"Aggregator ID: (\d+)", info)
    expected = ES_MAC if node == "srv-1" else MC_MAC
    ok = len(agg) == 3 and len(set(agg)) == 1 and "Number of ports: 2" in info
    for side, system in [("pe", expected), ("server", MAC[node])]:
        actors = [p[side]["actor"] for p in packets.values()]
        ok &= (all(a["system"] == system and (a["state"] & 0xfc) == 0x3c and a["number"] > 0
                   for a in actors) and len({(a["system_priority"], a["key"]) for a in actors}) == 1
               and len({a["number"] for a in actors}) == 2)
        other = "pe" if side == "server" else "server"
        ok &= all(p[side]["actor"] == p[other]["partner"] for p in packets.values())
    return dict(valid=ok, packets=packets, aggregator_ids=agg, bond=info, drops=stats)


def transit(src, dst, leaf, peer, vni):
    """Fixed TTL at source, VXLAN capture in both directions, IP_RECVTTL at destinations."""
    key = b"IRB" + os.urandom(8)
    with contextlib.ExitStack() as stack:
        taps = {d: stack.enter_context(wire(leaf, d)) for d in ("eth1", "eth2")}
        clients = {n: stack.enter_context(udp(n, 49101)) for n in (src, dst)}
        for s in clients.values():
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
            s.setsockopt(socket.IPPROTO_IP, 12, 1)  # IP_RECVTTL
            s.settimeout(2)
        ttl = []
        for i, (a, b) in enumerate(((src, dst), (dst, src))):
            data = payload(key, i)
            clients[a].sendto(data, (IP[b], 49101))
            buf, anc, flags, sa = clients[b].recvmsg(1024, 128)
            if flags or buf != data or sa != (IP[a], 49101):
                raise RuntimeError("Bad delivery")
            ttl.append(next(struct.unpack("=i", c)[0] for l, t, c in anc
                            if l == socket.IPPROTO_IP and t == socket.IP_TTL))
        time.sleep(.1)
        captures = [dict(seq=i, dev=d, **decode(raw)) for d, s in taps.items()
                    for i, raw, _, _ in frames(s, key, True)]
        stats = checked(taps, clients.items())
    routed = vni in (50001, 50002)
    ok = sorted(h["seq"] for h in captures) == [0, 1]
    for h in captures:
        i = h["seq"]
        a, b, x, y = ((leaf, peer, src, dst), (peer, leaf, dst, src))[i]
        svi = "vlan" + str(vni-49100)
        dmac = json.loads(ns(b, "ip", "-j", "link", "show", "dev", svi))[0]["address"] if routed else MAC[y]
        h.update(expected_dmac=dmac, sent_ttl=64, received_ttl=ttl[i])
        ok &= ((h["src"], h["dst"], h["vni"], h["inner_src"], h["inner_dst"], h["inner_dmac"]) ==
               (LO[a], LO[b], vni, IP[x], IP[y], dmac)
               and (h["inner_ttl"], ttl[i]) == ((63, 62) if routed else (64, 64)))
    return ok, dict(captures=captures, drops=stats)


def type5():
    from lab import vty
    node, prefix, dest = "leaf-3", "198.51.100.0/30", IP["outside"]
    rib = json.loads(vty(node, f"show bgp vrf RED ipv4 unicast {prefix} json"))
    fib = json.loads(ns(node, "ip", "-j", "route", "get", dest, "vrf", "RED", "fibmatch"))[0]
    specific = [l for l in vty(node, "show bgp l2vpn evpn route type 2").splitlines()
                if "[2]:" in l and f"[{dest}]" in l]
    route = vty(node, "show bgp l2vpn evpn route type 5")
    matching = [l for l in route.splitlines() if "[5]:[0]:[30]:[198.51.100.0] RD 10.255.0.14:50001" in l]
    ok, packet = transit("srv-2", "outside", node, "leaf-4", 50001)
    ok &= (not specific and len(matching) >= 1 and fib["dst"] == rib["prefix"] == prefix
           and fib["protocol"] == "bgp" and fib["gateway"] == LO["leaf-4"] and fib["dev"] == "vlan901"
           and any(p.get("bestpath", {}).get("overall") and p["valid"]
                   and p.get("importedFrom") == "10.255.0.14:50001" for p in rib["paths"]))
    return ok, dict(fibmatch=fib, rib=rib, type2_host=specific, type5=matching, packet=packet)


def oob_service(node):
    """A fresh TCP listener bound to the OOB master. Probe while it is live."""
    from inventory import OOB
    token = os.urandom(16)
    with network(node):
        server = socket.socket()
    with server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"OOB\0")
        server.bind((OOB[node], 0))
        server.listen(4)
        server.settimeout(1)
        addr = server.getsockname()
        def access(client):
            with network(client):
                sock = socket.socket()
            with sock:
                sock.settimeout(.75)
                try:
                    sock.connect(addr)
                except TimeoutError:
                    return {"client": client, "result": "timeout"}
                except OSError as err:
                    return {"client": client, "errno": err.errno}
                rc = 0
                with server.accept()[0] as conn:
                    conn.sendall(token)
                    return {"client": client, "errno": rc, "reply": sock.recv(16, socket.MSG_WAITALL) == token}
        probes = [access(n) for n in ("ops", "srv-2", "srv-5", "ops")]
        lookups = {v: ns(node, "ip", "route", "get", addr[0], "vrf", v, check=False)
                   for v in ("RED", "BLUE")}
        ok = (all(x in ("RTNETLINK answers: No route to host", "RTNETLINK answers: Network is unreachable")
                  for x in lookups.values()) and all(p.get("reply") for p in (probes[0], probes[-1]))
              and all(p.get("errno") in (101, 110, 113) or p.get("result") == "timeout"
                      for p in probes[1:3]))
        return dict(ok=ok, endpoint=addr, bind="OOB", probes=probes, lookups=lookups)


if __name__ == "__main__":
    from lab import inspect_nodes, run, vty
    inspect_nodes()
    print(json.dumps(dict(utc=run(["date", "-u", "-Iseconds"]), kernel=run(["uname", "-r"]),
                          frr=vty("leaf-1", "show version").splitlines()[0],
                          ecmp=ecmp(), lacp={n: lacpdu(n) for n in ("srv-1", "srv-7")}), indent=2))
