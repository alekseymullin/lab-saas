"""Numbered frames, capture and overload tests. Linux + Python >= 3.12."""
import collections
import contextlib
import errno
import json
import os
import re
import socket
import struct
import time
from inventory import MAC, IP, ESI, LO
from lab import PIDS, ns, vty

SOL_PACKET = 263
AUXDATA = 8
ETH_ALL = 3
EXPERIMENT = b"S26lab:"


@contextlib.contextmanager
def network(node):
    # setns changes only this thread. Always restore its original netns.
    with open("/proc/thread-self/ns/net", "rb") as old, open(f"/proc/{PIDS[node]}/ns/net", "rb") as new:
        if os.fstat(old.fileno()).st_ino == os.fstat(new.fileno()).st_ino:
            raise RuntimeError("Unsafe namespace")
        os.setns(new.fileno(), os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(old.fileno(), os.CLONE_NEWNET)


def wire(node, interface):
    with network(node):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_ALL))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**21)
        s.bind((interface, 0))
        s.setsockopt(SOL_PACKET, AUXDATA, 1)
        s.setblocking(False)
        return s


def udp(node, port=0):
    with network(node):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((IP[node], port))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**21)
        s.setblocking(False)
        return s


def payload(key, i):
    return key + struct.pack("!I", i) + b"." * 40


def checksum(h):
    total = sum(struct.unpack("!10H", h))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def packet(srcmac, dstmac, src, dst, data, i):
    # Legal IPv4 UDP zero checksum. Vary only the source port.
    msg = struct.pack("!HHHH", 30000+i, 49000, len(data)+8, 0) + data
    h = struct.pack("!BBHHHBBH4s4s", 69, 0, len(msg)+20, i, 0, 64, 17, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    h = h[:10] + struct.pack("!H", checksum(h)) + h[12:]
    return bytes.fromhex((dstmac + srcmac).replace(":", "")) + b"\x08\x00" + h + msg


def frames(s, key, outgoing=False, allow_down=False):
    while True:
        try:
            raw, anc, flags, sa = s.recvmsg(16384, 256)
        except BlockingIOError:
            return
        except OSError as err:
            if allow_down and err.errno == errno.ENETDOWN:  # AF_PACKET notification during an injected member failure
                return
            raise
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise RuntimeError("Truncated capture")
        if not outgoing and sa[2] == socket.PACKET_OUTGOING:
            continue
        p = raw.find(key)
        if p < 0:
            continue
        tag = None
        for level, typ, c in anc:
            if level == SOL_PACKET and typ == AUXDATA:
                flags, _, _, _, _, tci, _ = struct.unpack_from("=IIIHHHH", c)
                if flags & 16:
                    tag = tci
        if raw[12:14] == b"\x81\x00":
            tag = int.from_bytes(raw[14:16], "big")
            raw = raw[:12] + raw[16:]
            p -= 4
        yield struct.unpack_from("!I", raw, p + len(key))[0], raw, tag, sa[2]


def counts(seqs, total):
    if any(not 0 <= i < total for i in seqs):
        raise ValueError("Sequence outside transmitted range")
    seen = collections.Counter(seqs)
    missing = sorted(set(range(total)) - set(seen))
    return dict(sent=total, rx=len(seqs), unique=len(seen), missing=len(missing),
                duplicates=len(seqs)-len(seen), missing_sample=missing[:8],
                duplicate_sample=[i for i in sorted(seen) if seen[i] > 1][:8])


def raw_batch(src, dest, mode, n=24, alias=None):
    """Observe actual physical ingress on both server links, plus a remote witness."""
    from probes import checked
    key = EXPERIMENT + os.urandom(8)
    dmac = {"broadcast": "ff:ff:ff:ff:ff:ff", "multicast": "01:00:5e:66:55:44",
            "unknown": "02:26:99:55:44:33"}.get(mode, alias or MAC[dest])
    smac = alias if mode == "learn" else MAC[src]
    if mode == "learn":
        dmac = MAC[dest]
    source_dev = "bond0" if src in ("srv-1", "srv-7") else "eth1"
    with contextlib.ExitStack() as stack:
        tx = stack.enter_context(wire(src, source_dev))
        ports = {d: stack.enter_context(wire("srv-1", d)) for d in ("eth1", "eth2")}
        observer = stack.enter_context(wire("srv-2", "eth1"))
        sink = stack.enter_context(udp(dest, 49000))
        for i in range(n):
            data = payload(key, i)
            source_ip = IP[src]
            if mode in ("known", "learn", "warm", "cold"):
                frame = packet(smac, dmac, source_ip, IP[dest], data, i)
            elif src == "srv-1":
                # Vary L4 so the shared segment transmits on both members.
                frame = packet(smac, dmac, source_ip, IP[dest], data, i)
            else:
                frame = bytes.fromhex((dmac + smac).replace(":", "")) + b"\x88\xb5" + data
            tx.send(frame)
            time.sleep(.002)
        time.sleep(.20)
        received, outgoing = {}, {}
        for d, s in ports.items():
            cap = list(frames(s, key, outgoing=True))
            received[d] = [i for i, _, _, t in cap if t != socket.PACKET_OUTGOING]
            outgoing[d] = [i for i, _, _, t in cap if t == socket.PACKET_OUTGOING]
        remote = [i for i, *_ in frames(observer, key)]
        app = []
        while True:
            try:
                data = sink.recv(8192)
            except BlockingIOError:
                break
            if data.startswith(key):
                app.append(struct.unpack_from("!I", data, len(key))[0])
        stats = checked({**ports, "remote": observer}, [(dest, sink)])
        return {"drops": stats, "mode": mode, "src": src, "dst_mac": dmac, "src_mac": smac,
                "srv1_rx": counts(sum(received.values(), []), n),
                "rx_links": {d: len(v) for d, v in received.items()},
                "tx_links": {d: len(v) for d, v in outgoing.items()},
                "srv2_rx": counts(remote, n), "udp_rx": counts(app, n) if mode == "known" else None}


def binding(mac):
    rows = json.loads(ns("leaf-3", "bridge", "-j", "fdb", "show", "dev", "vx10110"))
    fdb = [r for r in rows if r["mac"] == mac]
    nh = {r["id"]: r for r in json.loads(ns("leaf-3", "ip", "-j", "nexthop", "show")) if "fdb" in r}
    ids = [r["nhid"] for r in fdb if "nhid" in r and "self" in r["flags"]]
    group = nh.get(ids[0], {}) if len(ids) == 1 else {}
    members = [nh.get(x["id"], {}) for x in group.get("group", [])]
    return dict(mac=mac, fdb=fdb, group=group, members=members)


def bound(state, expected):
    mac = state["mac"]
    fdb = state["fdb"]
    group = state["group"]
    members = state["members"]
    return (any(x.get("vlan") == 110 and x["mac"] == mac and x.get("master") == "br0"
                and "extern_learn" in x["flags"] for x in fdb)
            and len([x for x in fdb if "self" in x["flags"]]) == 1
            and any(x["mac"] == mac and "nhid" in x and x["nhid"] == group.get("id")
                    and {"extern_learn", "self"} <= set(x["flags"]) for x in fdb)
            and "fdb" in group and len(group.get("group", [])) == len(members) == len(expected)
            and all("fdb" in m and entry["id"] == m["id"] for entry, m in zip(group["group"], members))
            and {m["gateway"] for m in members} == set(expected))


def mac_state(mac):
    typ = vty("leaf-3", "show bgp l2vpn evpn route type 2")
    routes = [m.group(0) for m in re.finditer(r"(?m)^ \*[^\n]*\[2\]:\[0\]:\[48\]:\[" +
              re.escape(mac) + r"\][^\n]*\n(?: {12,}.*\n?){1,6}", typ+"\n")]
    origins = [ip for ip in (LO["leaf-1"], LO["leaf-2"]) if any(
        f" RD {ip}:10110\n" in x and f"ESI:{ESI}" in x and f"{ip}(spine-" in x
        and "RT:65000:10110" in x for x in routes)]
    return dict(**binding(mac), type2=routes, origins=origins)


def ready_mac(state):
    return bool(state["origins"]) and bound(state, [LO["leaf-1"], LO["leaf-2"]])


def warm_state(mac, timeout=9):
    end = time.monotonic() + timeout
    while True:
        state = mac_state(mac)
        if ready_mac(state) or time.monotonic() > end:
            return state
        time.sleep(.4)


def cold_warm():
    mac = "02:26:fe:" + ":".join(f"{i:02x}" for i in os.urandom(3))
    before = mac_state(mac)
    if before["type2"] or before["fdb"]:
        raise RuntimeError("Test alias already present")
    cold = raw_batch("srv-2", "srv-1", "cold", 12, mac)
    learned = raw_batch("srv-1", "srv-2", "learn", 1, mac)
    state = warm_state(mac)
    warm = raw_batch("srv-2", "srv-1", "warm", 96, mac) if ready_mac(state) else None
    return dict(alias=mac, before=before, cold=cold, learned=learned, after=state, warm=warm, post=mac_state(mac))


def routed_flows(src, dest, n=64):
    """Real UDP sockets. Count on the two physical client links."""
    host = next(h for h in (src, dest) if h in ("srv-1", "srv-7"))
    from probes import checked
    key = EXPERIMENT + os.urandom(8)
    with contextlib.ExitStack() as stack:
        member = {d: stack.enter_context(wire(host, d)) for d in ("eth1", "eth2")}
        receiver = stack.enter_context(udp(dest, 49100))
        for i in range(n):
            with udp(src, 31000+i) as tx:
                tx.sendto(payload(key, i), (IP[dest], 49100))
            time.sleep(.002)
        time.sleep(.25)
        actual = []
        while True:
            try:
                data = receiver.recv(8192)
            except BlockingIOError:
                break
            if data.startswith(key):
                actual.append(struct.unpack_from("!I", data, len(key))[0])
        paths = {d: [i for i, _, _, pt in frames(s, key, True)
                     if (pt == socket.PACKET_OUTGOING) == (src == host)] for d, s in member.items()}
        stats = checked(member, [(dest, receiver)])
        return {"drops": stats, "src": src, "dst": dest, "members": {d: len(s) for d,s in paths.items()},
                "application": counts(actual, n), "wire": counts(sum(paths.values(), []), n)}


def alias_test():
    """Withhold only leaf-2 Type-2s. Both Ethernet A-D routes must remain."""
    node = "leaf-2"
    peers = [LO["spine-1"], LO["spine-2"]]
    def config():
        return vty(node, "show running-config")
    def change(on):
        cmds = ["configure terminal"]
        if on:
            cmds += ["route-map ALIAS-TEST deny 10", "match evpn route-type macip", "exit",
                     "route-map ALIAS-TEST permit 20", "exit"]
        cmds += ["router bgp 65000", "address-family l2vpn evpn"]
        cmds += [("" if on else "no ") + f"neighbor {p} route-map ALIAS-TEST out" for p in peers]
        cmds += ["exit-address-family", "exit"]
        if not on:
            cmds += ["no route-map ALIAS-TEST"]
        vty(node, *cmds, "end")
    def wait_for(origins):
        end = time.monotonic() + 14
        while True:
            s = mac_state(MAC["srv-1"])
            if (ready_mac(s) and s["origins"] == origins) or time.monotonic() >= end:
                return s
            time.sleep(.4)
    cfg = config()
    if "ALIAS-TEST" in cfg or any(f"neighbor {p} route-map" in cfg for p in peers):
        raise RuntimeError("Pre-existing EVPN policy")
    both = [LO["leaf-1"], LO["leaf-2"]]
    result = {"initial": wait_for(both)}
    if result["initial"]["origins"] != both:
        raise RuntimeError("Missing either Type-2 origin before alias trial")
    try:
        change(True)
        result["one"] = wait_for(both[:1])
        result["ead"] = vty("leaf-3", "show bgp l2vpn evpn route type 1")
        result["traffic"] = routed_flows("srv-2", "srv-1", 96)
        result["post"] = mac_state(MAC["srv-1"])
    finally:
        change(False)
        result["restored"] = wait_for(both)
        if "ALIAS-TEST" in config() or not ready_mac(result["restored"]) or result["restored"]["origins"] != both:
            raise RuntimeError("EVPN export did not recover")
    return result
