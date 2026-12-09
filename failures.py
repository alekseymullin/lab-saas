"""Bounded fault injection. Only named lab interfaces, automatic restoration."""
import collections
from pathlib import Path
import re
import subprocess as sp
import contextlib
import json
import os
import socket
import struct
import threading
import time

from inventory import IP, ESI, ES_MAC, MC_MAC, LO, ROUTERS, OOB
from lab import container, run, ns, vty, wait_ready, parallel, session_check
from traffic import udp, payload, wire, frames, warm_state, ready_mac, MAC
from verify import ping, clean, lacp, ead_ok
from traffic import binding, bound, network
from probes import checked, oob_service
from qos import SO_TIMESTAMPNS, percentiles
from lab import nsargs, neighbors

SPINE = [("spine-1", f"eth{i}") for i in range(1,5)]
LINK = [("leaf-3","eth1")]
MEMBER = [("leaf-2","eth3")]
MC_MEMBER = [("srv-7","eth1")]
PEER = [("leaf-3","peer0")]
LEAF2 = [("leaf-2",d) for d in ("eth1","eth2")]
PRIMARY = [("leaf-3",d) for d in ("eth1","eth2","eth3","peer0")]
SECONDARY = [("leaf-4",d) for d in ("eth1","eth2","eth3","peer0")]
ALLOWED = set(SPINE + LINK + MEMBER + MC_MEMBER + PEER + LEAF2 + PRIMARY + SECONDARY)


def flip(links, state):
    if not set(links) <= ALLOWED or state not in ("down","up"):
        raise ValueError(links)
    for n,d in links:
        ns(n,"ip","link","set","dev",d,state)


def policy(on):
    start = ["configure terminal"]
    if on:
        start += ["route-map DRAIN deny 10","exit"]
    neg = "" if on else "no "
    start += ["router bgp 65000",neg+"bgp graceful-shutdown","address-family l2vpn evpn"]
    for peer in ("10.255.0.1","10.255.0.2"):
        start += [f"{neg}neighbor {peer} route-map DRAIN out"]
    start += ["exit-address-family","exit"]
    if not on:
        start += ["no route-map DRAIN"]
    result = vty("leaf-2",*start,"end")
    if "Unknown command" in result or "Ambiguous" in result:
        raise RuntimeError(result)


def restore():
    flip(sorted(ALLOWED),"up")
    rejoin_client_port()
    if "DRAIN" in vty("leaf-2","show running-config") or "bgp graceful-shutdown" in vty("leaf-2","show running-config"):
        policy(False)
    wait_ready()
    time.sleep(15)
    print("Port recovery:",lacp("srv-1",ES_MAC)[0],lacp("srv-7",MC_MAC)[0])


def flags(links):
    return {f"{n}/{d}": "UP" in json.loads(ns(n, "ip", "-j", "link", "show", "dev", d))[0]["flags"]
            for n, d in links}


def reset_links(saved):
    for label, was_up in saved.items():
        flip([tuple(label.split("/"))], "up" if was_up else "down")


@contextlib.contextmanager
def observe(code, evidence):
    """Timestamp netlink notifications at receipt and poll LACP transitions."""
    nodes = {"F01": ["spine-1", "leaf-3", "leaf-4"], "F02": ["leaf-3"],
             "F03": ["leaf-2", "leaf-3"]}.get(code, ["leaf-3", "leaf-4", "leaf-1"])
    host = "srv-1" if code == "F03" else "srv-7" if code.startswith("MC") else None
    stop = threading.Event()
    events, errors, jobs, polls = [], [], [], []
    def monitor(node, p):
        try:
            for line in p.stdout:
                if re.search(r"10\.255\.0\.1[1-4]|10\.10\.20\.|192\.0\.2\.|eth[1234]|bond[17]|"
                             r"peer0|vlan220|fdb|5368709|2684354|FAILED|INCOMPLETE", line):
                    events.append((time.monotonic(), node, line.strip()))
        except Exception as err:
            errors.append(repr(err))
    def poll(client, bond):
        previous = None
        try:
            with network(client):
                while not stop.is_set():
                    data = Path("/proc/thread-self/net/bonding",bond).read_text()
                    states = re.findall(r"port state: (\d+)", data)
                    if states != previous:
                        events.append((time.monotonic(), client, bond+" actor+partner " + ",".join(states)))
                        previous = states
                    stop.wait(.02)
        except Exception as err:
            errors.append(repr(err))
    origin = time.monotonic()
    evidence["events"] = []
    try:
        for node in nodes:
            p = sp.Popen(nsargs(node, "ip", "-o", "monitor", "link", "route", "nexthop", "neigh"),
                         stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
            jobs.append((p, threading.Thread(target=monitor, args=(node, p), daemon=True)))
            jobs[-1][1].start()
        if host:
            peers = [("leaf-2","bond1")] if host == "srv-1" else [("leaf-3","bond7"),("leaf-4","bond7")]
            for args in [(host, "bond0"), *peers]:
                thread = threading.Thread(target=poll, args=args, daemon=True)
                polls.append(thread)
                thread.start()
        yield origin
    finally:
        stop.set()
        for p, t in jobs:
            if p.poll() is not None:
                errors.append(f"ip monitor stopped: {p.returncode}")
            else:
                p.terminate()
            p.wait(3)
            t.join(2)
            p.stdout.close()
            if t.is_alive():
                errors.append("ip monitor reader stuck")
        for thread in polls:
            thread.join(2)
            if thread.is_alive():
                errors.append("LACP poll stuck")
        evidence["events"] = [[round((ts-origin)*1000, 2), n, line] for ts, n, line in sorted(events)]
        if errors or not events:
            raise RuntimeError(f"Monitor failure: {errors}")


class Stream:
    """Independent UDP sequence in each direction across sixteen 5-tuples."""
    def __init__(self, src, dst, port, period, origin, taps):
        self.src, self.dst, self.port = src, dst, port
        self.period, self.origin = period, origin
        self.key = b"S26-drain"+os.urandom(8)
        self.tx = [udp(src, port+1+i) for i in range(16)]
        self.rx = udp(dst, port)
        self.rx.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.stop = threading.Event()
        self.sent, self.received, self.errors, self.marks = [], [], [], {}
        self.arrival, self.exceptions = [], []
        self.member = next((h for h in (src,dst) if h in ("srv-1","srv-7")),None)
        self.ports = {d:wire(self.member,d) for d in ("eth1","eth2")} if self.member else {}
        self.legs = {d:[] for d in self.ports}
        self.taps = {label:wire(*label.split("/")) for label in taps}
        self.witness = collections.defaultdict(set)
        self.thread = threading.Thread(target=self.worker,daemon=True)

    def read(self):
        for d,s in self.ports.items():
            self.legs[d].extend(i for i,raw,_,pt in frames(s,self.key,True,allow_down=True)
                                if raw[23] == 17 and (pt==socket.PACKET_OUTGOING)==(self.member==self.src))
        for label, s in self.taps.items():
            for i, raw, _, pt in frames(s, self.key, True, allow_down=True):
                if raw[23] == 17:
                    self.witness[label + ("/out" if pt == socket.PACKET_OUTGOING else "/in")].add(i)
        while True:
            try:
                data, anc, flags, sa = self.rx.recvmsg(1024, 128)
            except BlockingIOError:
                return
            if data.startswith(self.key):
                seq = struct.unpack_from("!I", data, len(self.key))[0]
                if (flags or data != payload(self.key, seq) or
                        sa != (IP[self.src], self.port+1+seq%16) or seq >= len(self.sent)):
                    raise RuntimeError("Bad UDP data or tuple")
                sec, nsec = next(struct.unpack("=qq", c) for level, typ, c in anc
                                 if level == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS)
                self.arrival.append(sec * 10**9 + nsec)
                self.received.append(seq)

    def worker(self):
        try:
            deadline = time.monotonic()
            while not self.stop.is_set():
                i = len(self.sent)
                buf = payload(self.key, i)
                self.sent.append(time.monotonic())
                try:
                    if self.tx[i%16].sendto(buf, (IP[self.dst],self.port)) != len(buf):
                        raise RuntimeError("Short UDP write")
                except OSError as err:
                    self.errors.append([i,err.errno])
                self.read()
                deadline = max(deadline+self.period, time.monotonic())
                self.stop.wait(max(0,deadline-time.monotonic()))
            time.sleep(.25)
            self.read()
        except BaseException as error:
            self.exceptions.append(repr(error))

    def mark(self,label):
        self.marks[label] = len(self.sent)

    def finish(self):
        self.stop.set()
        self.thread.join(3)
        try:
            if self.thread.is_alive() or self.exceptions or len(self.received) < 2:
                raise RuntimeError(f"UDP worker failed: {self.exceptions}")
            stats = checked({**self.ports, **self.taps}, [(self.dst, self.rx)])
        finally:
            for s in [*self.tx,self.rx,*self.ports.values(),*self.taps.values()]:
                s.close()
        seen = collections.Counter(self.received)
        n = len(self.sent)
        lost = [i for i in range(n) if not seen[i]]
        dup = [i for i in seen if seen[i]>1]
        phases = {}
        marks = list(self.marks.items())+[("end",n)]
        def ms(i):
            return round((self.sent[i]-self.origin)*1000, 3)
        for (k,a),(_,b) in zip(marks,marks[1:]):
            phases[k] = {"first":a,"past_last":b,"sent":b-a, "start_ms":ms(a) if b>a else None,
                         "lost":sum(a<=i<b for i in lost),"duplicate_copies":sum(seen[i]-1 for i in dup if a<=i<b),
                         "members":{d:sum(a<=i<b for i in values) for d,values in self.legs.items()}}
        dt = percentiles([(b-a)*1000 for a,b in zip(self.sent,self.sent[1:])])
        rx = sorted(self.arrival)
        dr = percentiles([(b-a)/1e6 for a,b in zip(rx,rx[1:])])
        return dict(src=self.src,dst=self.dst,sent=n,unique=len(seen),loss=len(lost),lost_seq=lost,
                    duplicates=sum(seen[i]-1 for i in dup),duplicate_seq=sorted(dup),errors=self.errors,
                    tx_success=n-len(self.errors), drops=stats, lost_tx_ms=[ms(i) for i in lost],
                    wire_matches_app=collections.Counter(sum(self.legs.values(), [])) == seen if self.ports else None,
                    witnesses={key:dict(unique=len(v), lost_seen=sorted(v.intersection(lost))) for key,v in self.witness.items()},
                    target_ms=self.period*1000, tx_interval_ms=dt, rx_interval_ms=dr,
                    max_tx_interval_ms=dt["p100"], max_rx_interval_ms=dr["p100"], phases=phases)


@contextlib.contextmanager
def sampling(src, dst, evidence, period=.04, origin=None, taps=()):
    origin = origin or time.monotonic()
    flows = [Stream(a,b,p,period,origin,taps) for a,b,p in ((src,dst,42000),(dst,src,42100))]
    def mark(label):
        for f in flows:
            f.mark(label)
    mark("before")
    for f in flows:
        f.thread.start()
    try:
        time.sleep(2)
        yield mark
    finally:
        for f in flows:
            f.stop.set()
        errors = []
        evidence["udp"] = []
        for f in flows:
            try:
                evidence["udp"].append(f.finish())
            except Exception as err:
                errors.append(repr(err))
        if errors:
            raise RuntimeError(errors)


def stable(evidence):
    return all(not f["errors"] and f["phases"][k]["sent"]>=20 and not f["phases"][k]["lost"] and
               not f["phases"][k]["duplicate_copies"] for f in evidence["udp"] for k in ("before","isolated","after"))


def es_status():
    lines = vty("leaf-3","show bgp l2vpn evpn route type 1")
    return {"ead":[l.strip() for l in lines.splitlines() if ESI in l and " RD " in l],
            "both_ead":ead_ok(lines), "binding":binding(MAC["srv-1"])}


def both_pe(d):
    return d["both_ead"] and bound(d["binding"], [LO["leaf-1"], LO["leaf-2"]])


def per_es(d, peer):
    return any("[1]:[4294967295]:" in x and " RD "+LO[peer]+":" in x for x in d["ead"])


def single_pe(d):
    # Mass withdrawal is scoped to Ethernet A-D per ES (MAX-ET), RFC 7432 section 8.2.
    # The per-EVI route alone does not make an active remote nexthop.
    return (per_es(d,"leaf-1") and not per_es(d,"leaf-2")
            and bound(d["binding"], [LO["leaf-1"]]))


def until(fn, timeout=18):
    end = time.monotonic()+timeout
    while True:
        value = fn()
        if value or time.monotonic()>end:
            return value
        time.sleep(.5)


def mc_status():
    data = {}
    for n in ("leaf-3","leaf-4"):
        data[n] = {"routes":ns(n,"ip","route","show","table",1099),
                   "svi":json.loads(ns(n,"ip","-j","link","show","dev","vlan220"))[0]["flags"],
                   "member":json.loads(ns(n,"ip","-j","link","show","dev","eth3"))[0]["flags"],
                   "guard":run(["docker","exec",container(n),"tail","-5","/tmp/peer-guard.log"],check=False)}
    data["server"] = ns("srv-7","cat","/proc/net/bonding/bond0").split("Slave Interface")[0]
    return data


def rib_sample(origin):
    def sample(pair):
        node, dest = pair
        prefix = LO[dest] + "/32"
        def stamp():
            return round((time.monotonic()-origin)*1000, 3)
        return dict(node=node, prefix=prefix, start_ms=stamp(),
                    fib=ns(node, "ip", "route", "show", prefix),
                    frr=vty(node, "show ip route "+prefix, "show bgp ipv4 unicast "+prefix, check=False),
                    end_ms=stamp())
    return parallel(sample, [("spine-1", "leaf-3"), ("spine-1", "leaf-4"),
                             ("leaf-3", "leaf-4"), ("leaf-4", "leaf-3")])


def outage(r,code,title,links,src,dst,delay=6):
    evidence = {"links":links, "before":[ping(src,IP[dst],3),ping(dst,IP[src],3)]}
    if links == MEMBER:
        evidence["initial_es"] = es_status()
    if "srv-7" in (src,dst):
        evidence["initial_mc"] = mc_status()
    recovered = False
    saved = evidence["original"] = flags(links)
    if not all(saved.values()):
        raise RuntimeError(f"Unhealthy baseline {saved}")
    if links == SPINE:
        taps = ["spine-1/eth3", "spine-1/eth4", "spine-2/eth3", "spine-2/eth4"]
    elif links == MEMBER:
        taps = ["leaf-2/eth1", "leaf-2/eth2", "leaf-2/eth3", "leaf-2/bond1"]
    elif code.startswith("MC"):
        taps = [f"leaf-{i}/{port}" for i in (3,4) for port in ("eth3","vlan220","eth1","eth2")]
    else:
        taps = []
    with observe(code, evidence) as origin, sampling(src,dst,evidence,origin=origin,taps=taps) as mark:
        try:
            mark("failure")
            flip(links,"down")
            time.sleep(delay)
            evidence["down_flags"] = flags(links)
            evidence["down"] = [ns(n,"ip","-br","link","show","dev",d) for n,d in links]
            if links == MEMBER:
                evidence["withdrawn"] = es_status()
            if "srv-7" in (src,dst):
                evidence["mc"] = mc_status()
            if links in (LINK,SPINE):
                evidence["survivor"] = ns("leaf-3","ip","route","show",LO["leaf-4"]+"/32")
            if links in (PRIMARY, SECONDARY):
                evidence["isolated_oob"] = ping("ops", OOB[links[0][0]], 3)
            if links == SPINE:
                evidence["rib_down"] = rib_sample(origin)
                evidence["oob"] = ping("ops","172.29.99.1",4)
            mark("isolated")
            evidence["during"] = []
            for h,target in ((src,dst),(dst,src)):
                try:
                    evidence["during"].append(ping(h,IP[target],4))
                except RuntimeError as err:
                    evidence["during"].append({"node":h,"target":IP[target],"sent":0,"received":0,
                                               "duplicates":0,"error":str(err)})
            time.sleep(1.4)
        finally:
            mark("recovery")
            reset_links(saved)
            if links == SPINE:
                evidence["rib_return"] = rib_sample(origin)
            wait_ready(65)
            if "srv-7" in (src,dst):
                if not until(lambda:lacp("srv-7",MC_MAC)[0]):
                    raise RuntimeError("srv-7 aggregator recovery timeout")
            if links == MEMBER:
                if not until(lambda:lacp("srv-1",ES_MAC)[0]):
                    raise RuntimeError("srv-1 aggregator recovery timeout")
            time.sleep(5)
            if links == MEMBER:
                evidence["restored_es"] = es_status()
            if "srv-7" in (src,dst):
                evidence["restored_mc"] = mc_status()
            evidence["restored_flags"] = flags(links)
            if links in (LINK, SPINE):
                evidence["restored_fib"] = json.loads(ns("leaf-3", "ip", "-j", "route", "show", LO["leaf-4"]+"/32"))
            if links == SPINE:
                evidence["rib_up"] = rib_sample(origin)
            mark("after")
            evidence["after"] = [ping(src,IP[dst],4),ping(dst,IP[src],4)]
            recovered = all(map(clean,evidence["after"]))
            time.sleep(1.3)
    ok = (stable(evidence) and all(p["sent"]==4 and clean(p) for p in evidence["during"]) and recovered
          and not any(evidence["down_flags"].values()) and evidence["restored_flags"] == saved)
    if "srv-7" in (src,dst):
        ok &= all("UP" in evidence["restored_mc"][n]["svi"] and "UP" in evidence["restored_mc"][n]["member"]
                  for n in ("leaf-3","leaf-4")) and lacp("srv-7", MC_MAC)[0]
    if links in (LINK,SPINE):
        ok &= ("dev eth2" in evidence["survivor"] and "dev eth1" not in evidence["survivor"]
               and {x["dev"] for x in evidence["restored_fib"][0].get("nexthops", [])} == {"eth1", "eth2"})
    if links == MEMBER:
        ok &= (single_pe(evidence["withdrawn"]) and both_pe(evidence["initial_es"])
               and both_pe(evidence["restored_es"]) and lacp("srv-1", ES_MAC)[0])
    if links in (PRIMARY, SECONDARY):
        ok &= clean(evidence["isolated_oob"])
    if links == PEER:
        ok &= ("UP" not in evidence["mc"]["leaf-4"]["member"] and "UP" not in evidence["mc"]["leaf-4"]["svi"]
               and "UP" in evidence["mc"]["leaf-3"]["member"] and "Number of ports: 1" in evidence["mc"]["server"]
               and "Number of ports: 2" in evidence["restored_mc"]["server"])
    if links == MC_MEMBER:
        ok &= ("192.0.2.13 " not in evidence["mc"]["leaf-4"]["routes"]
               and "UP" not in evidence["mc"]["leaf-3"]["svi"] and "Number of ports: 1" in evidence["mc"]["server"])
    r.add(code,ok,title,evidence)
    if links == SPINE:
        r.add("OOB3",clean(evidence["oob"]) and not any(evidence["down_flags"].values()) and evidence["restored_flags"] == saved,"OOB with all four spine-1 data links down",evidence["oob"])


def overlay_state():
    def read_pair(pair):
        local, peer = pair
        row = neighbors(local, "l2vpn evpn")[LO[peer]]
        return {k: row.get(k) for k in ("state", "connectionsEstablished", "peerUptimeMsec", "pfxRcd")}
    pairs = [(a, b) for rr in ("spine-1", "spine-2") for a, b in (("leaf-2", rr), (rr, "leaf-2"))]
    return dict(zip([f"{a}/{b}" for a,b in pairs], parallel(read_pair, pairs)))


def wait_overlay(e, origin, isolated):
    # A short physical isolation can leave a stale Established session on an RR.
    # Require both ends of both sessions to go down, then a fresh generation
    # and consecutive positive samples of the exact return MAC and flood list.
    deadline = time.monotonic() + (25 if isolated else 40)
    stable_since = None
    generation = None
    samples = e["overlay_down" if isolated else "overlay_return"] = []
    while time.monotonic() < deadline:
        peers = overlay_state()
        now = time.monotonic()
        sample = dict(ms=round((now-origin)*1000, 2), peers=peers)
        samples.append(sample)
        if isolated:
            if all(p["state"] and p["state"] != "Established" for p in peers.values()):
                return
        else:
            rows = json.loads(ns("leaf-2", "bridge", "-j", "fdb", "show", "dev", "vx10110"))
            remote = {x["mac"] for x in rows if x.get("dst") == LO["leaf-3"] and "self" in x["flags"]}
            sample["return_fdb"] = sorted(remote)
            fresh = all(p["state"] == "Established" and
                        p["connectionsEstablished"] > e["overlay_initial"][k]["connectionsEstablished"]
                        for k, p in peers.items())
            current = [p["connectionsEstablished"] for p in peers.values()]
            if fresh and {MAC["srv-2"], "00:00:00:00:00:00"} <= remote:
                if stable_since is None or generation != current:
                    generation, stable_since = current, now
                if now-stable_since >= 3:
                    return
            else:
                stable_since = None
        time.sleep(.45)
    raise RuntimeError(f"EVPN transition timeout, isolated={isolated}: {samples[-1]}")


def rejoin_client_port():
    """Restore the srv-1 port after coordinated maintenance."""
    master = json.loads(ns("srv-1", "ip", "-j", "link", "show", "dev", "eth2"))[0].get("master")
    if master is None:
        ns("srv-1", "ip", "link", "set", "dev", "eth2", "down")
        ns("srv-1", "ip", "link", "set", "dev", "eth2", "master", "bond0")
    elif master != "bond0":
        raise RuntimeError(f"Unexpected srv-1 eth2 master: {master}")
    ns("srv-1", "ip", "link", "set", "dev", "eth2", "up")


def client_on_first_port():
    ports = json.loads(ns("srv-1", "ip", "-j", "-d", "link", "show", "master", "bond0"))
    if len(ports) == 1 and ports[0]["ifname"] == "eth1":
        state = ports[0]["linkinfo"]["info_slave_data"]
        if (state["mii_status"] == "UP" and
                all(state[key] & 0xfc == 0x3c for key in ("ad_actor_oper_port_state", "ad_partner_oper_port_state"))):
            return {"member": "eth1", "lacp": state}
    return None


def maintenance(r, trial):
    name = "F04" if trial == 1 else f"F04-{trial}"
    saved = flags(MEMBER+LEAF2)
    e = {"original": saved, "overlay_initial": overlay_state()}
    if not all(saved.values()):
        raise RuntimeError(f"Unhealthy baseline {saved}")
    ping("srv-1",IP["srv-2"],4)
    ping("srv-2",IP["srv-1"],4)
    e["initial"] = warm_state(MAC["srv-1"])
    if not ready_mac(e["initial"]) or not lacp("srv-1",ES_MAC)[0]:
        r.add(name,"BLOCKED","Maintenance requires both active ES paths",e)
        return
    taps = ["leaf-2/eth3", "leaf-2/bond1", "leaf-2/eth1", "leaf-2/eth2"]
    with (observe("F03", e) as origin, sampling("srv-1","srv-2",e,.003,origin,taps) as mark,
          contextlib.ExitStack() as client_restore):
        try:
            mark("drain")
            policy(True)
            e["policy"] = [l.strip() for l in vty("leaf-2","show running-config").splitlines()
                           if "DRAIN" in l or "graceful-shutdown" in l]
            drained = until(lambda:single_pe(es_status()),20)
            e["drained"] = es_status()
            if not drained or any("10.255.0.12:" in x for x in e["drained"]["ead"]):
                raise RuntimeError("No verified withdrawal. Aborting before disconnect")
            # FRR drained the fabric-to-server path. Stop the client's use of
            # this member while leaf-2 is still able to forward in-flight traffic.
            client_restore.callback(rejoin_client_port)
            ns("srv-1", "ip", "link", "set", "dev", "eth2", "nomaster")
            e["client_drained"] = until(client_on_first_port, 5)
            if not e["client_drained"]:
                raise RuntimeError("Client bond failed to converge on eth1")
            mark("client_only")
            time.sleep(1)
            mark("isolate")
            flip(MEMBER,"down")
            time.sleep(1.5)
            flip(LEAF2,"down")
            time.sleep(2)
            mark("isolated")
            e["oob"] = ping("ops","172.29.99.12",5)
            e["tcp"] = oob_service("leaf-2")
            e["down_flags"] = flags(MEMBER+LEAF2)
            e["isolated"] = [ns("leaf-2","ip","-br","link","show","dev",d) for _,d in MEMBER+LEAF2]
            wait_overlay(e, origin, isolated=True)
        finally:
            mark("recovery")
            reset_links({k:v for k,v in saved.items() if not k.endswith("eth3")})
            wait_ready(60)
            wait_overlay(e, origin, isolated=False)
            e["return_path"] = ping("leaf-2", LO["leaf-3"], 5, dev=LO["leaf-2"])
            if not clean(e["return_path"]):
                raise RuntimeError("Return underlay not ready")
            reset_links({"leaf-2/eth3":saved["leaf-2/eth3"]})
            client_restore.close()
            if not until(lambda:lacp("srv-1",ES_MAC)[0]):
                raise RuntimeError("LACP not synchronized")
            time.sleep(2)
            e["before_export"] = es_status()
            mark("export")
            policy(False)
            if not until(lambda:both_pe(es_status())):
                raise RuntimeError("Both A-D paths did not return")
            time.sleep(1)
            e["restored_flags"] = flags(MEMBER+LEAF2)
            e["restored"] = es_status()
            mark("after")
            time.sleep(2)
    ok = (stable(e) and single_pe(e["before_export"]) and single_pe(e["drained"])
          and both_pe(e["restored"]) and e["restored_flags"] == saved and not any(e["down_flags"].values())
          and sum("route-map DRAIN out" in line for line in e["policy"]) == 2
          and "bgp graceful-shutdown" in e["policy"]
          and not re.search("DRAIN|bgp graceful-shutdown", vty("leaf-2", "show running-config")) and
          all(x["loss"]==0 and x["duplicates"]==0 and not x["errors"]
              and x["wire_matches_app"] and x["tx_interval_ms"]["p99"] <= 5
              and x["max_tx_interval_ms"] < 40 and all(p["sent"] > 0 for p in x["phases"].values())
              and min(x["phases"]["before"]["members"].values())>0
              and x["phases"]["client_only"]["members"] == {"eth1": x["phases"]["client_only"]["sent"], "eth2": 0}
              and x["phases"]["client_only"]["sent"] >= 20
              and x["phases"]["isolated"]["members"]["eth2"]==0
              and min(x["phases"]["after"]["members"].values())>0 for x in e["udp"])
          and lacp("srv-1",ES_MAC)[0] and any("10.255.0.12:" in l for l in e["restored"]["ead"]))
    r.add(name,ok,"EVPN export withdrawal and coordinated srv-1 bond drain, isolation and return, 3 ms UDP, zero loss or duplicates",e)
    r.add("OOB4" if trial == 1 else f"OOB4-{trial}", clean(e["oob"]) and e["tcp"]["ok"]
          and not any(e["down_flags"].values()) and e["restored_flags"] == saved,
          "OOB TCP and ICMP during leaf-2 isolation, tenant controls",dict(ping=e["oob"],service=e["tcp"]))


def exercise(r,maintenance_only=False):
    scenarios = [
        ("F01","All spine-1 fabric ports down",SPINE,"srv-2","srv-3",8),
        ("F02","One leaf-3 to spine-1 link down",LINK,"srv-2","srv-3",5),
        ("F03","ES member loss, EAD withdrawal, FDB and recovery",MEMBER,"srv-1","srv-2",7),
        ("MC06","srv-7 member loss and status withdrawal",MC_MEMBER,"srv-7","srv-6",7),
        ("MC07","Peer-link loss, secondary must fence itself",PEER,"srv-7","srv-6",7),
        ("MC08","Secondary peer isolated from fabric, client and primary",SECONDARY,"srv-7","srv-6",8),
        ("MC09","Primary peer isolated from fabric, client and secondary",PRIMARY,"srv-7","srv-8",8)]
    saved = flags(sorted(ALLOWED))
    config = vty("leaf-2","show running-config")
    if (not all(saved.values()) or "DRAIN" in config or "bgp graceful-shutdown" in config
            or re.search(r"neighbor 10\.255\.0\.[12] route-map",config)):
        r.add("FAULT-PRE","BLOCKED","Existing outage or maintenance policy. No changes made", saved)
        return
    try:
        for i in range(1,4):
            print("Maintenance", i, flush=True)
            maintenance(r,i)
        if not maintenance_only:
            for args in scenarios:
                print("Injecting",args[0],flush=True)
                outage(r,*args)
    except Exception as error:
        r.add("FAULT-ERROR","BLOCKED","Aborted; restoring the topology",repr(error))
    finally:
        if flags(sorted(ALLOWED)) != saved:
            reset_links(saved)
        cfg = vty("leaf-2","show running-config")
        if "DRAIN" in cfg or "bgp graceful-shutdown" in cfg:
            policy(False)
        wait_ready()
        time.sleep(3)
        result = dict(initial=saved, final=flags(sorted(ALLOWED)), bgp=dict(zip(ROUTERS,parallel(session_check,ROUTERS))),
                      mh=lacp("srv-1",ES_MAC)[0], mc=lacp("srv-7",MC_MAC)[0],
                      svis={n:[vty(n,f"show evpn vni {v}") for v in (50001,50002)]
                            for n in ROUTERS if n.startswith("leaf-")},
                      probes=[ping(h,IP[d],4) for h,d in [("srv-1","srv-2"),("srv-2","srv-3"),
                                                         ("srv-6","srv-7"),("srv-5","srv-8"),("srv-2","outside")]])
        r.add("F05",result["initial"] == result["final"] and all(result["bgp"].values()) and result["mh"] and result["mc"] and all(map(clean,result["probes"]))
              and all("SVI-If: vlan901" in a and "SVI-If: vlan902" in b for a,b in result["svis"].values()),
              "Sessions, LACP and services restored",result)
