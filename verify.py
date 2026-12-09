#!/usr/bin/env python3
"""Functional acceptance. Explicit evidence for each verdict; a failed test stays failed."""
import argparse
import datetime
import hashlib
import json
import os
import re
import time
from pathlib import Path
from inventory import (IMAGE, SPINES, LEAVES, LO, OOB, VRFS, AS, FABRIC, ROUTERS, IP,
                       MAC, ES_MAC, ESI, MC_MAC, NODES, LINKS, HOSTS, SERVICES, access,
                       uplinks, gateway_mac)
from lab import ROOT, PIN, run, container, inspect_nodes, ns, vty, neighbors, parallel
from traffic import cold_warm, raw_batch, ready_mac, warm_state, routed_flows, alias_test
from probes import ecmp, transit, lacpdu, oob_service, type5
from qos import qos


def manifest():
    files = [ROOT / f for f in ("inventory.py", "render.py", "lab.py", "verify.py", "traffic.py",
                                "probes.py", "qos.py", "failures.py", "fabric.clab.yml")]
    files += sorted(p for p in (ROOT / "configs").rglob("*") if p.is_file())
    return {f.relative_to(ROOT).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest() for f in files}



def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


class Report:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            raise SystemExit(f"Use a new report path: {self.path}")
        self.data = {"started": now(), "runtime_sha256": manifest(), "results": {}}

    def add(self, name, ok, description, evidence):
        status = ("PASS" if ok else "FAIL") if isinstance(ok, bool) else ok
        if status not in ("PASS", "FAIL", "BLOCKED", "NOT TESTED"):
            raise ValueError(f"Bad verdict: {status}")
        if name in self.data["results"]:
            raise ValueError(f"Duplicate test: {name}")
        self.data["results"][name] = dict(status=status, time=now(), test=description, evidence=evidence)
        self.data["finished"] = now()
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False)+"\n")
        tmp.replace(self.path)
        print(f"{status:10} {name:16} {description}", flush=True)

    def group(self, name, fn):
        try:
            fn(self)
        except Exception as error:
            self.add(name+"-ERROR", "BLOCKED", "Test interrupted", repr(error))

    def exit(self):
        return int(any(c["status"] != "PASS" for c in self.data["results"].values()))


def ping(n, addr, count=4, size=56, dev=None, timeout=1):
    out = ns(n, "ping", "-n", "-c", count, "-W", timeout, "-i", ".1", "-M", "do", "-s", size,
             *(["-I", dev] if dev else []), addr, check=False, timeout=12)
    m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
    if not m or int(m[1]) != count:
        raise RuntimeError(f"Invalid probe {n} -> {addr}: {out}")
    return {"node": n, "target": addr, "interface": dev, "ip_bytes": size+28, "sent": count,
            "received": int(m[2]), "duplicates": out.count("(DUP!)"),
            "summary": next(l for l in out.splitlines() if "transmitted" in l)}


def clean(c):
    return c["sent"] == c["received"] and not c["duplicates"]


def exact(c):
    return c["unique"] == c["sent"] and not c["duplicates"] and c["missing"] == 0


def sessions(r):
    images = run(["docker", "image", "inspect", IMAGE, "--format", "{{json .RepoDigests}}"])
    env = {"versions": {n: vty(n, "show version").splitlines()[0] for n in ROUTERS},
           "docker": run(["docker", "version", "--format", "{{.Server.Version}}"]),
           "image": images, "kernel": run(["uname", "-r"]), "debian": Path("/etc/debian_version").read_text().strip(),
           "python": run(["python3", "-V"]), "ip": run(["ip", "-V"]), "tc": run(["tc", "-V"]),
           "clab": [l.strip() for l in run(["containerlab", "version"]).splitlines() if "version:" in l]}
    env["modules"] = [
        m for m in ("8021q", "bonding", "bridge", "vxlan", "vrf", "sch_htb", "cls_flower",
                    "cls_matchall", "cls_fw", "act_skbedit", "act_pedit", "act_csum", "act_mirred", "act_gact")
        if Path("/sys/module", m).exists()]
    env["image_id"] = run(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"])
    env["running"] = {n: run(["docker", "inspect", container(n), "--format", "{{.Image}}"]) for n in NODES}
    env["coupled_control"] = {n: json.loads(ns(n, "ip", "-d", "-j", "link", "show", "dev", "bond0"))
                              [0]["linkinfo"]["info_data"]["coupled_control"] for n in ("srv-1", "srv-7")}
    env["vm_hash_policy"] = Path("/proc/sys/net/ipv4/fib_multipath_hash_policy").read_text().strip()
    env["providers"] = {n: vty(n, "show zebra dplane providers") for n in LEAVES[:2]}
    actual = {}
    for n in NODES:
        actual[n] = {d["ifname"]: d["mtu"] for d in json.loads(ns(n, "ip", "-j", "link"))}
    def mtu(ep):
        n, port = ep.split(":")
        return actual[n][port]
    ok = (all(mtu(a) == mtu(b) == m for a,b,m in LINKS) and PIN in json.loads(images)
          and set(env["running"].values()) == {env["image_id"]} and not any(env["coupled_control"].values()))
    r.add("A01", ok and all("10.7.1" in v for v in env["versions"].values()),
          "16 containers, 26 link endpoint pairs, FRR on all routers", {"environment": env, "interfaces": actual})
    for key, af in [("A02","ipv4 unicast"), ("A03","l2vpn evpn")]:
        result, ok = {}, True
        for n in ROUTERS:
            p = neighbors(n, af)
            wanted = ({y: (AS[n], AS[peer]) for _,_,peer,y in uplinks(n)} if key == "A02"
                      else {LO[x]: (65000,65000) for x in (SPINES if n in LEAVES else LEAVES)})
            result[n] = {k: [v["localAs"],v["remoteAs"],v["state"],v["pfxRcd"]] for k,v in p.items()}
            ok &= (set(wanted) == set(p) and all(result[n][k][:3] == [*pair,"Established"]
                                                 for k,pair in wanted.items()))
        r.add(key, ok, f"{af}: exact peer sets, ASNs and Established at both ends", result)
    probes = parallel(lambda t: ping(t[0], LO[t[1]], 2, dev=LO[t[0]]),
                      [(a,b) for a in ROUTERS for b in LEAVES if a != b])
    r.add("A04", all(map(clean, probes)), "VTEP loopbacks from all other routers", probes)
    paths, ok = {}, True
    for a in LEAVES:
        for b in LEAVES:
            if a == b:
                continue
            dst = LO[b]+"/32"
            bgp = json.loads(vty(a, f"show bgp ipv4 unicast {dst} json"))["paths"]
            rib = [(p["aspath"]["string"],p["nexthops"][0]["ip"]) for p in bgp if p.get("multipath") and p["valid"]]
            fib = json.loads(ns(a,"ip","-j","route","show",dst))[0]
            paths[f"{a} {b}"] = {"rib": rib, "fib": fib}
            expected = {y for *_, y in uplinks(a)}
            ok &= (len(rib) == 2 and {h for _,h in rib} == expected and
                   all(x == f"65100 {AS[b]}" for x,_ in rib) and
                   {x["gateway"] for x in fib.get("nexthops",[])} == expected)
    r.add("A05", ok, "BGP multipath and Linux ECMP for all 12 ordered VTEP pairs", paths)
    p = parallel(lambda t: ping(*t), [(s,y,3,9188,a) for s,a,x,l,b,y in FABRIC])
    r.add("A06", all(map(clean,p)), "DF IPv4 9216 on all eight /31s", p)
    e = ecmp()
    r.add("A07", min(e["distribution"]) > 0 and e["outer_ports"] > 1 and e["paired"]
          and exact(e["wire"]) and exact(e["application"]) and set(e["policy"].values()) == {1},
          "128 UDP flows, matched leaf uplinks and spine ingress, outer source ports", e)


def tenants(r):
    gateways = [(h,f"10.10.{SERVICES[v][1]}.1") for h,(v,_,_) in HOSTS.items()]
    parallel(lambda t: ping(*t, count=2), gateways)
    time.sleep(2)
    gw = parallel(lambda t: ping(*t), gateways)
    ok = all(map(clean, gw))
    for p in gw:
        h = p["node"]
        p["neigh"] = ns(h,"ip","neigh","show","to",p["target"])
        ok &= gateway_mac(HOSTS[h][0]) in p["neigh"]
    for n in LEAVES:
        for v,_,_ in access(n):
            addr = json.loads(ns(n,"ip","-j","addr","show","dev",f"vlan{v}"))[0]
            ok &= (addr["address"] == gateway_mac(v) and addr["master"] == SERVICES[v][0]
                   and any(ipa["local"] == f"10.10.{SERVICES[v][1]}.1" for ipa in addr["addr_info"]))
    r.add("B01", ok, "All gateway IPs, local SVI MAC, server ARP and VRF bindings", gw)
    for code,desc,pairs,size in [
        ("B02","L2 stretch RED and BLUE",[(4,2),(2,4),(5,6),(6,5)],56),
        ("B03","Intra-tenant routed paths",[(2,3),(3,2),(4,3),(5,8),(8,5),(6,8)],56),
        ("B04","Border RED in both directions",[(2,0),(0,2),(4,0),(0,4)],56),
        ("B05","IPv4 9000 DF over L2VNI and L3VNI",[(4,2),(5,6),(2,3),(5,8)],8972),
        ("B06","Cross-tenant and BLUE to outside negative controls",[(2,7),(4,8),(5,3),(6,3),(6,0),(5,0),(0,8)],56)]:
        def host(i):
            return f"srv-{i}" if i else "outside"
        p = parallel(lambda t: ping(host(t[0]), IP[host(t[1])], 4, size), pairs)
        r.add(code, all(x["received"] == 0 for x in p) if code == "B06" else all(map(clean,p)),desc,p)
    # Same destination and same subnet in separate VRFs. Verify different ARP owners.
    checks = [(h,ping(h,IP["srv-1"],4),ns(h,"ip","neigh","show","to",IP["srv-1"])) for h in ("srv-2","srv-6")]
    table = {n:{t:ns(n,"ip","route","show","table",i) for t,(i,_,_) in VRFS.items()} for n in LEAVES}
    ok = (all(clean(t[1]) for t in checks) and MAC["srv-1"] in checks[0][2] and MAC["srv-5"] in checks[1][2]
          and all("198.51.100.0/30" in b["RED"] and "198.51.100" not in b["BLUE"] and
                  "10.10.30.0/24" not in b["RED"] for b in table.values()))
    r.add("B07",ok,"Identical 10.10.10.11 resolves to different MACs. Separate FIBs",dict(arp=checks, routes=table))
    for code,src,dst,leaf,remote,vni in [("B08","srv-2","srv-3","leaf-3","leaf-4",50001),
                                         ("B09","srv-5","srv-8","leaf-1","leaf-4",50002),
                                         ("B10","srv-2","srv-4","leaf-3","leaf-1",10110)]:
        ok, observed = transit(src, dst, leaf, remote, vni)
        r.add(code, ok, f"{src} to {dst} and return, VNI {vni}, inner DMAC and TTL", observed)
    ok, evidence = type5()
    r.add("B11", ok, "RED Type-5 /30, no host Type-2, fibmatch and border packet path", evidence)


def evpn(r):
    for typ, remote, vni, pattern in [(2,"leaf-3",10110,MAC["srv-2"]),(3,"leaf-3",10110,LO["leaf-3"]),
                                       (5,"leaf-4",50001,"198.51.100.0"),(5,"leaf-4",50002,"10.10.30.0")]:
        rd = f"{LO[remote]}:{vni}"
        routes = vty("leaf-1",f"show bgp l2vpn evpn route type {typ}")
        selected = [m.group(0) for m in re.finditer(rf"(?m)^.*\[{typ}\]:.*\[{re.escape(pattern)}\].* RD {re.escape(rd)}\n(?: {{12,}}.*\n?){{1,5}}",routes+"\n")]
        ok = (len(selected)>=2 and all(f"RT:65000:{vni}" in l for l in selected)
              and all(any(f"{LO[remote]}({rr})" in l for l in selected) for rr in SPINES))
        r.add(f"EV{typ}-{vni}",ok,f"Type-{typ}, RD {rd}, RT, VTEP next-hop from both RRs",selected)
    mapping = {n:vty(n,"show evpn vni","show bgp l2vpn evpn vni") for n in LEAVES}
    for n in LEAVES:
        mapping[n] += "\n" + ns(n,"bridge","vlan","show")
    ok = all(all(re.search(rf"(?m)^{vni}\s+L3\s+vx{vni}\s+.*{vrf}\s+{v}\b",mapping[n])
                 for vrf,(_,vni,v) in VRFS.items()) and
             all(not SERVICES[v][2] or re.search(rf"(?m)^{SERVICES[v][2]}\s+L2\s+vx{SERVICES[v][2]}.*{SERVICES[v][0]}\s+{v}\b",mapping[n])
                 for v,_,_ in access(n)) for n in LEAVES)
    for n in LEAVES:
        for vrf,(_,vni,vid) in VRFS.items():
            detail = vty(n,f"show evpn vni {vni}")
            ok &= (f"SVI-If: vlan{vid}" in detail and "State: Up" in detail and f"Tenant VRF: {vrf}" in detail)
            mapping[n] += "\n"+detail
    r.add("EV-MAP",ok,"Active VNI/VRF/VID maps and L3 SVI on all leaves",mapping)


def lacp(n, mac):
    out = ns(n, "cat", "/proc/net/bonding/bond0")
    head, *slaves = out.split("Slave Interface: ")
    agg = re.search(r"Aggregator ID: (\d+)", head)
    ok = bool(agg and "Number of ports: 2" in head and f"Partner Mac Address: {mac}" in head
              and sorted(s.splitlines()[0] for s in slaves) == ["eth1", "eth2"])
    for s in slaves:
        states = [int(x) for x in re.findall(r"port state: (\d+)", s)]
        ok = (ok and "MII Status: up" in s and f"Aggregator ID: {agg[1]}\n" in s
              and len(states) == 2 and all((x & 0xfc) == 0x3c for x in states)
              and f"system mac address: {mac}" in s)
    return ok, out


def ead_ok(text):
    blocks = re.findall(r"(?m)^ \*[^\n]*\[1\]:[^\n]*\n(?: {12,}.*\n?){1,5}", text + "\n")
    for n in LEAVES[:2]:
        ip = LO[n]
        for tag in ("4294967295", "0"):
            prefix = f"[1]:[{tag}]:[{ESI}]:[32]:[0.0.0.0]:[0] RD {ip}:"
            if not all(any(prefix in x and f"{ip}({rr})" in x and "RT:65000:10110" in x
                           and ("ESI-label-Rt:AA" in x if tag != "0" else prefix+"10110\n" in x)
                           for x in blocks) for rr in SPINES):
                return False
    return True


def alias(r):
    a = alias_test()
    t = a["traffic"]
    ok = (all(ready_mac(a[k]) and a[k]["origins"] == [LO["leaf-1"]]
              and all(" RD 10.255.0.12:" not in x for x in a[k]["type2"]) for k in ("one", "post"))
          and ead_ok(a["ead"]) and exact(t["wire"]) and exact(t["application"])
          and min(t["members"].values()) > 0)
    r.add("MH-A", ok, "Single Type-2 origin, two A-D origins, both paths deliver, export restored", a)


def mh(r):
    ok, detail = lacp("srv-1",ES_MAC)
    r.add("MH01",ok,"Both actor and partner synchronized, collecting and distributing",detail)
    pdu = lacpdu("srv-1")
    r.add("LACP1", ok and pdu["valid"], "srv-1 LACPDU both directions, unique PE ports", pdu)
    es = [json.loads(vty(n,"show evpn es detail json"))[0] for n in LEAVES[:2]]
    ok = all(x["esi"] == ESI and x["accessPort"]=="bond1" and "operUp" in x["flags"]
             and "readyForBgp" in x["flags"] and x["vniCount"]==1 for x in es)
    r.add("MH02",ok and "df" in es[0]["flags"] and "nonDF" in es[1]["flags"] and
          [x["dfPreference"] for x in es]==[500,100],"ESI, ready state and exactly one preferred DF",es)
    rt = {t:vty("leaf-3",f"show bgp l2vpn evpn route type {t}") for t in [1,4]}
    ok = ead_ok(rt[1]) and all(f"[4]:[{ESI}]:[32]:[{LO[n]}] RD {LO[n]}:" in rt[4]
                               for n in LEAVES[:2])
    r.add("MH03",ok,"Type-1 per ES/EVI and Type-4 from both PEs",rt)
    ping("srv-1",IP["srv-2"],3)
    state = warm_state(MAC["srv-1"])
    if ready_mac(state):
        reverse = [vty(n,"show bgp l2vpn evpn route type 2") for n in LEAVES[:2]]
        fdb = [ns(n,"bridge","fdb","show","dev","vx10110") for n in LEAVES[:2]]
        ok = (all(any(l.startswith(MAC["srv-2"] + " ") and "dst 10.255.0.13" in l
                      for l in txt.splitlines()) for txt in fdb)
              and all(any(MAC["srv-2"] in l and " RD 10.255.0.13:10110" in l
                          for l in txt.splitlines()) for txt in reverse))
        state["return_fdb"] = fdb
        state["return_type2"] = [[l for l in text.splitlines() if MAC["srv-2"] in l] for text in reverse]
        r.add("MH04",ok,"Type-2 with ESI, MAC NHG and return FDB before generating known traffic",state)
        if ok:
            a = routed_flows("srv-2", "srv-1", 96)
            b = routed_flows("srv-1", "srv-2", 96)
            ok = all(exact(x["application"]) and exact(x["wire"]) and min(x["members"].values()) > 0
                     for x in (a, b))
            r.add("MH05", ok, "Real server IPs, 96 UDP tuples each way, both ports", [a, b])
            r.group("MH-A", alias)
        else:
            r.add("MH05","BLOCKED","Missing return FDB or Type-2",state)
    else:
        r.add("MH04",False,"Type-2 and FDB must exist before known unicast", state)
        r.add("MH05","BLOCKED","No confirmed known-unicast state",state)
    cw = cold_warm()
    r.add("MH06",cw["warm"] is not None and exact(cw["warm"]["srv1_rx"]) and exact(cw["cold"]["srv1_rx"])
          and ready_mac(cw["post"]) and sum(cw["learned"]["tx_links"].values()) == 1,
          "Fresh source MAC, cold then dynamically learned with Type-2",cw)
    r.add("MH-W", cw["warm"] is not None and exact(cw["warm"]["srv1_rx"])
          and ready_mac(cw["post"]) and min(cw["warm"]["rx_links"].values()) > 0,
          "Dynamically learned warm MAC, 96 tuples via both PEs", cw["warm"])
    back = []
    for mode in ("broadcast","multicast","unknown"):
        a = raw_batch("srv-2","srv-1",mode)
        r.add("BUM-"+mode, exact(a["srv1_rx"]),f"No duplicate {mode} to the ES",a)
        back.append(raw_batch("srv-1","srv-2",mode))
    r.add("MH07", all(b["srv1_rx"]["rx"]==0 and exact(b["srv2_rx"]) and min(b["tx_links"].values())>0 for b in back),
          "Split horizon, no reflected frame on the ES",back)


def mlag(r):
    ok, detail = lacp("srv-7",MC_MAC)
    r.add("MC01",ok,"Shared system ID and both aggregating members",detail)
    pdu = lacpdu("srv-7")
    r.add("LACP7", ok and pdu["valid"], "srv-7 LACPDU both directions, unique PE ports", pdu)
    updates = {n:vty(n,"show bgp vrf SYNC ipv4 unicast") for n in LEAVES[2:]}
    ok = all(all(f"192.0.2.{i}/32" in s for i in [13,14,103,104]) and "169.254.44." in s
             for s in updates.values())
    r.add("MC02",ok,"Peer link: both heartbeat and member routes in SYNC",updates)
    def counters():
        d = {}
        for n in LEAVES[2:]:
            d[n] = {}
            for dev in ("peer220", "bond7"):
                filters = json.loads(ns(n, "tc", "-s", "-j", "filter", "show", "dev", dev, "ingress"))
                action, = [a for f in filters if f["pref"] == 10 for a in f.get("options", {}).get("actions", [])
                           if a["kind"] == "mirred" and a["to_dev"] == ("bond7" if dev == "peer220" else "peer220")]
                d[n][dev] = action["stats"]["packets"]
        return d
    before = counters()
    for n in LEAVES[2:]:
        ns(n,"ip","neigh","flush","dev","vlan220")
    prep = [ping(n,IP["srv-7"],4) for n in ("srv-6","srv-8")]
    after = counters()
    directions = [f"{a} to {b}" for a, b in (LEAVES[2:], LEAVES[2:][::-1])
                  if after[a]["bond7"] > before[a]["bond7"] and after[b]["peer220"] > before[b]["peer220"]]
    details = {}
    for n in LEAVES[2:]:
        details[n] = {"arp": ns(n,"ip","neigh","show","dev","vlan220"),
                      "fdb": ns(n,"bridge","fdb","show","br","vlan220"),
                      "tc": ns(n,"tc","-s","filter","show","dev","peer220","ingress"),
                      "port": ns(n,"bridge","-d","link","show","dev","peer220")}
    ok = (all(clean(p) for p in prep) and all(MAC["srv-7"] in d["arp"] and
          MAC["srv-7"]+" dev bond7" in d["fdb"] and "isolated on" in d["port"]
          for d in details.values()) and bool(directions))
    r.add("MC03", ok, "ARP mirror and peer reinjection delta in at least one measured direction",
          dict(probes=prep, peers=details, before=before, after=after, observed=directions))
    tests = [routed_flows(a,b) for a,b in [("srv-6","srv-7"),("srv-8","srv-7"),("srv-7","srv-6"),("srv-7","srv-8")]]
    ok = (all(exact(x["application"]) and exact(x["wire"]) for x in tests)
          and all(min(x["members"].values())>0 for x in tests[2:])
          and all(sum(x["members"][d] for x in tests[:2])>0 for d in ("eth1","eth2")))
    r.add("MC04",ok,"Both ports actually forward in both directions, 4x64 UDP",tests)
    r.add("MC05","BLOCKED","Full MLAG, arbitrary FDB and LACP state synchronization",
          "Only one IPv4 attachment, ARP replication and BGP liveness. No general ICCP/peer database.")


def oob(r):
    a = parallel(lambda n:ping("ops",OOB[n],3),ROUTERS)
    b = parallel(lambda n:ping(n,"172.29.99.254",3,dev="OOB"),ROUTERS)
    tables = {n:ns(n,"ip","route","show","table","1090") for n in ROUTERS}
    r.add("OOB1",all(map(clean,a+b)) and all("dev oob0" in s for s in tables.values()),
          "OOB-VRF and ops, bidirectional on six routers",dict(probes=a+b,tables=tables))
    bad = [ping(h,"172.29.99.254",2) for h in ("srv-2","srv-5")]
    excluded = {n:[ns(n,"ip","route","get",IP["srv-2"],"vrf","OOB",check=False),
                   ns(n,"ip","route","get","172.29.99.254","vrf","RED",check=False),
                   ns(n,"ip","route","get","172.29.99.254","vrf","BLUE",check=False)] for n in LEAVES}
    r.add("OOB2", all(not p["received"] for p in bad) and all(
          t in ("RTNETLINK answers: No route to host", "RTNETLINK answers: Network is unreachable")
          for row in excluded.values() for t in row),
          "No tenant to OOB or OOB to tenant route",dict(negative=bad,lookups=excluded))


    service = oob_service("leaf-2")
    r.add("OOB5", service["ok"], "OOB-bound TCP from ops only, RED and BLUE denied", service)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="runs/"+time.strftime("%Y%m%d-%H%M%S")+".json")
    parser.add_argument("--only", choices=["base","mh","mc","qos","oob","failures","maintenance"])
    parser.add_argument("--failures",action="store_true",help="Include reversible outages after functional tests")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Use sudo")
    inspect_nodes()
    r = Report(args.out)
    for name,fn in [("base",sessions),("base",tenants),("base",evpn),("mh",mh),("mc",mlag),("oob",oob),("qos",qos)]:
        if args.only in (None,name):
            r.group(fn.__name__,fn)
    if args.failures or args.only in ("failures","maintenance"):
        from failures import exercise
        exercise(r,args.only=="maintenance")
    print(r.path)
    raise SystemExit(r.exit())


if __name__ == "__main__":
    main()
