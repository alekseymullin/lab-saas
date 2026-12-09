"""Two equal-rate HTB classes. A/B swap changes only the borrowing priorities."""
import contextlib
import json
import math
import os
import shlex
import socket
import struct
import time

from inventory import IP, LO, QOS, QOS_CLASSES
from lab import ns
from probes import checked, decode
from render import htb_class
from traffic import counts, frames, payload, udp, wire

SRC, DST = "srv-4", "srv-2"
PORTS = (46000, 46001)
HANDLES = ("1:10", "1:20")
SO_TIMESTAMPNS = 35  # Linux amd64, SCM_TIMESTAMPNS, two 64-bit longs


def percentiles(values):
    if not values:
        raise RuntimeError("No timing samples")
    v = sorted(values)
    return {f"p{p}": round(v[math.ceil(p*len(v)/100)-1], 4) for p in (50, 99, 100)}


def snapshot():
    node, dev = QOS
    def tc(what, *args):
        return json.loads(ns(node, "tc", "-s", "-j", what, "show", "dev", dev, *args))
    classes = {x["handle"]: x for x in tc("class")}
    queues = {x["handle"]: x for x in tc("qdisc")}
    filters = {x["options"]["classid"]: x["options"] for x in tc("filter", "parent", "1:")
               if "options" in x}
    return dict(classes=classes, queues=queues, filters=filters)


def priorities(swapped):
    for handle, _, prio in QOS_CLASSES:
        ns(QOS[0], *shlex.split(htb_class(handle, 2-prio if swapped else prio, "change")))


def select_ports():
    """Find one real 5-tuple per DSCP via the SAME egress. Never change a FIB."""
    ns(SRC, "ping", "-c", 3, "-W", 1, IP[DST])
    time.sleep(1)
    key = b"qos-path" + os.urandom(8)
    with contextlib.ExitStack() as stack:
        sinks = [stack.enter_context(udp(DST, p)) for p in PORTS]
        taps = {d: stack.enter_context(wire(QOS[0], d)) for d in ("eth4", QOS[1], "eth2")}
        for i in range(48):
            with udp(SRC, 35000+i) as tx:
                tx.sendto(payload(key, i), (IP[DST], PORTS[i % 2]))
            time.sleep(.002)
        time.sleep(.12)
        access = {i: [raw[15] >> 2, tag >> 13, tag & 4095]
                  for i, raw, tag, _ in frames(taps["eth4"], key)}
        paths = {d: [(i, decode(raw)) for i, raw, _, pt in frames(s, key, True)
                     if pt == socket.PACKET_OUTGOING] for d, s in taps.items() if d != "eth4"}
        chosen = []
        for j in range(2):
            candidates = [(i, h) for i, h in paths[QOS[1]] if i % 2 == j]
            if not candidates:
                raise RuntimeError(f"No flow to {PORTS[j]} used {QOS}")
            i, h = candidates[0]
            chosen.append(dict(seq=i, access=access[i], outer=h))
        indices = [i for path in paths.values() for i, _ in path]
        return dict(node=QOS[0], dev=QOS[1], chosen=chosen, paths=counts(indices, 48),
                    access_count=len(access), drops=checked(taps, [(DST, s) for s in sinks]),
                    sender_qdiscs=json.loads(ns(SRC, "tc", "-j", "qdisc", "show")),
                    marking=ns(SRC, "tc", "-s", "filter", "show", "dev", "eth1.110", "egress"))


def load(ports, seconds=4, pps=2500):
    # At 1200 bytes, 2500 packets/s targets 24 Mbit/s of UDP payload PER class.
    key = b"qos" + os.urandom(8)
    received, delays = [[], []], [[], []]
    with contextlib.ExitStack() as stack:
        sinks = [stack.enter_context(udp(DST, p)) for p in PORTS]
        sources = [stack.enter_context(udp(SRC, p)) for p in ports]
        for s in sinks:
            s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        def drain():
            for j, s in enumerate(sinks):
                while True:
                    try:
                        data, anc, flags, addr = s.recvmsg(2048, 128)
                    except BlockingIOError:
                        break
                    if not data.startswith(key):
                        continue
                    if flags or len(data) != 1200 or addr != (IP[SRC], ports[j]):
                        raise RuntimeError("Invalid QoS datagram")
                    seq, sent_ns = struct.unpack_from("!IQ", data, len(key))
                    sec, nsec = next(struct.unpack("=qq", a) for level, typ, a in anc
                                     if level == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS)
                    delta = (sec * 10**9 + nsec - sent_ns) / 10**6
                    if delta < 0:
                        raise RuntimeError("CLOCK_REALTIME stepped backwards")
                    received[j].append(seq)
                    delays[j].append(delta)
        before = snapshot()
        start_wall, start = time.time_ns(), time.monotonic_ns()
        sent = 0
        while (now := time.monotonic_ns()) - start < seconds * 10**9:
            due = start + sent * 10**9 // pps
            if now < due:
                time.sleep((due-now)/10**9)
                continue
            for j, tx in enumerate(sources):
                data = (key + struct.pack("!IQ", sent, time.time_ns())).ljust(1200, b".")
                if tx.sendto(data, (IP[DST], PORTS[j])) != len(data):
                    raise RuntimeError("Short UDP write")
            sent += 1
            drain()
        duration = (time.monotonic_ns() - start) / 10**9
        if abs((time.time_ns() - start_wall)/10**9 - duration) > .001:
            raise RuntimeError("Unstable measurement clock")
        for _ in range(40):
            time.sleep(.01)
            drain()
        stats = checked({}, [(DST, s) for s in sinks])
        after = snapshot()
    def delta(k, part, fields):
        def counters(s):
            obj = s[part][k]
            if part == "filters":
                return obj["actions"][0]["stats"]
            return obj.get("stats", obj)
        return {f: counters(after)[f] - counters(before)[f] for f in fields}
    results = []
    for j, k in enumerate(HANDLES):
        c = delta(k, "classes", ("bytes", "packets", "drops", "borrowed"))
        q = delta(k[2:]+":", "queues", ("bytes", "packets", "drops"))
        f = delta(k, "filters", ("bytes", "packets", "drops"))
        results.append(dict(port=PORTS[j], **counts(received[j], sent), delay_ms=percentiles(delays[j]),
                            samples=len(delays[j]), filter_delta=f, class_delta=c, queue_delta=q,
                            fabric_tx_mbps=round(8*c["bytes"]/duration/1e6, 3),
                            rx_payload_mbps=round(len(received[j])*9600/duration/1e6, 3)))
    return dict(target_pps_each=pps, offered_payload_mbps_each=pps*9600/1e6,
                actual_sent_payload_mbps_each=round(sent*9600/duration/1e6, 3), seconds=duration,
                flows=results, socket_drops=stats, before=before, after=after,
                overlimits=delta("1:1", "classes", ("overlimits",))["overlimits"])


def valid_load(trial, reverse):
    if trial["actual_sent_payload_mbps_each"] <= 20 or trial["overlimits"] <= 0:
        return False
    for j, k in enumerate(HANDLES):
        f = trial["flows"][j]
        c, q, act = f["class_delta"], f["queue_delta"], f["filter_delta"]
        # Other control frames in the same DSCP class can also be counted.
        extra = act["packets"] - f["sent"]
        if not (0 <= extra <= f["sent"]*.01 and f["rx"] == f["unique"] > 0
                and f["samples"] == f["rx"] and f["missing"] > 0 and not act["drops"]
                and c["packets"] == q["packets"] and c["drops"] == q["drops"] > 0
                and c["packets"]+c["drops"] == act["packets"]
                and 0 <= c["packets"] - f["rx"] <= extra):
            return False
        for snap in (trial["before"], trial["after"]):
            cls, keys = snap["classes"][k], snap["filters"][k]["keys"]
            if not (cls["prio"] == (2 if bool(j) != reverse else 0) and cls["rate"] == 500000
                    and cls["ceil"] == snap["classes"]["1:1"]["rate"] == 2500000
                    and keys["ip_proto"] == "udp" and keys["dst_port"] == 4789
                    and keys.get("ip_tos", 0) == (0 if j else 184) and keys["ip_tos_mask"] == "fc"
                    and snap["queues"][k[2:]+":"]["options"]["limit"] == 32):
                return False
    return True


def qos(r):
    path = select_ports()
    a, b = path["chosen"]
    ok = (path["paths"]["unique"] == path["access_count"] == 48 and not path["paths"]["duplicates"]
          and all(q["kind"] in ("clsact", "noqueue", "mq") for q in path["sender_qdiscs"]))
    for i, flow in enumerate((a, b)):
        h = flow["outer"]
        ok &= (flow["access"] == ([0, 0, 110] if i else [46, 5, 110])
               and h["dscp"] == flow["access"][0] and h["vni"] == 10110
               and h["src"] == LO[QOS[0]] and h["dst"] == LO["leaf-3"]
               and h["inner_dport"] == PORTS[i] and h["inner_sport"] == 35000 + flow["seq"])
    r.add("Q01", ok, "PCP and DSCP on access, same uplink, VXLAN inherits DSCP, no server shaping", path)
    ports = [x["outer"]["inner_sport"] for x in (a, b)]
    first = load(ports)
    try:
        priorities(True)
        second = load(ports)
    finally:
        priorities(False)
    restored = snapshot()
    valid = (ok and valid_load(first, False) and valid_load(second, True)
             and all(restored["classes"][k]["prio"] == i*2 for i, k in enumerate(HANDLES)))
    r.add("Q02", valid, "Fabric flower/class/pfifo deltas, sequence loss and one-way kernel RX timing",
          dict(normal=first, reversed=second, restored=restored))
    def wins(t, j):
        winner, loser = t["flows"][j], t["flows"][1-j]
        return (winner["unique"] > 1.5*loser["unique"] and winner["missing"] < loser["missing"]
                and winner["class_delta"]["borrowed"] > loser["class_delta"]["borrowed"])
    r.add("Q03", valid and wins(first, 0) and wins(second, 1),
          "Equal 4 Mbit/s guarantees, 20 Mbit/s cap, advantage reverses with prio only",
          {name: x["flows"] for name, x in [("normal", first), ("reversed", second)]})
