#!/usr/bin/env python3
"""Offline checks for the delivered files. No Linux privileges or network needed."""
from collections import Counter
import hashlib
import ipaddress
import json
import re
import xml.etree.ElementTree as ET

from inventory import FABRIC, HOSTS, LINKS, MAC, NODES, OOB, ROUTERS
from render import ROOT, render


def check():
    if not __debug__:
        raise SystemExit("Run without -O so validation is enabled")
    for name,data in render().items():
        assert (ROOT/name).read_bytes() == data.encode(), f"Regenerate {name}"
    ends = [ep for a,b,_ in LINKS for ep in (a,b)]
    assert len(ends) == len(set(ends)) == 52
    assert {e.split(":")[0] for e in ends} == set(NODES)
    assert len(set(MAC.values())) == len(HOSTS) == 8
    for s,a,x,l,b,y in FABRIC:
        prefix = ipaddress.ip_network(x+"/31")
        assert ipaddress.ip_address(y) in prefix and x!=y
        assert (s+":"+a,l+":"+b,9216) in LINKS
    for n in ROUTERS:
        script = (ROOT / "configs" / n / "linux.sh").read_text(encoding="utf-8")
        assert "ip link set oob0 master OOB" in script
        for line in script.splitlines():
            if line.startswith("bridge fdb"):
                assert "dev br0 self local vlan" in line and not any(m in line for m in MAC.values())
    for path in [ROOT/"README.md",*sorted((ROOT/"docs").glob("*.md"))]:
        body = path.read_text(encoding="utf-8")
        for link in re.findall(r"\]\(([^)]+)\)",body):
            if not link.startswith(("https://","http://","#")):
                assert (path.parent/link.split("#")[0]).exists(), (path,link)
    diagrams = ET.parse(ROOT/"docs/fabric.drawio").findall("diagram")
    assert len(diagrams) == 2
    for dia in diagrams:
        cells = dia.findall(".//mxCell")
        ids = {x.get("id") for x in cells}
        assert len(ids)==len(cells)
        for e in cells:
            if e.get("edge") == "1":
                assert e.get("source") in ids and e.get("target") in ids
    graph = Counter((c.get("source"),c.get("target")) for c in diagrams[0].findall(".//mxCell[@edge='1']"))
    assert graph == Counter((a.split(":")[0],b.split(":")[0]) for a,b,_ in LINKS if not b.startswith("ops:"))
    for i,router in enumerate(ROUTERS,1):
        assert (f"{router}:oob0",f"ops:eth{i}",1500) in LINKS
        assert OOB[router] in diagrams[0].find(f".//mxCell[@id='o{router}']").get("value")
    for svg in ("fabric.svg","services.svg"):
        assert ET.parse(ROOT/"docs"/svg).getroot().tag.endswith("svg")
    report = (ROOT/"docs/acceptance-34f3b46.md").read_text(encoding="utf-8")
    raw = (ROOT/"evidence/acceptance.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() in report
    d = json.loads(raw)["results"]
    matrix = re.findall(r"^\| ([A-Za-z0-9-]+) \| [^|]+ \| (PASS|FAIL|BLOCKED|NOT TESTED) \|$",report,re.M)
    assert len(matrix)==len(d) and dict(matrix)=={k:v["status"] for k,v in d.items()}
    for key in ("PASS","FAIL","BLOCKED","NOT TESTED"):
        assert f"{sum(x['status']==key for x in d.values())} {key}" in report
    for key,b in d.items():
        e = b["evidence"]
        if not isinstance(e,dict) or "udp" not in e:
            continue
        a,c = e["udp"]
        assert a["sent"]==c["sent"]
        for s in (a,c):
            assert s["sent"]==sum(p["sent"] for p in s["phases"].values())
            assert s["loss"]==len(s["lost_seq"])==s["sent"]-s["unique"]
            assert s["loss"]==sum(p["lost"] for p in s["phases"].values())
        recovery = [sum(x["lost"] for p,x in t["phases"].items() if p in ("recovery","export")) for t in (a,c)]
        line = f"| {key} | {a['src']} → {c['src']} | {a['sent']} | {a['loss']} | {c['loss']} | {recovery[0]} / {recovery[1]} |"
        assert line in report, key
    final_check(d)


def verify_evidence_hashes(folder):
    hashes = (folder / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    listed = set()
    for entry in hashes:
        digest, name = entry.split("  ", 1)
        assert name not in listed and "/" not in name and "\\" not in name
        listed.add(name)
        assert hashlib.sha256((folder/name).read_bytes()).hexdigest() == digest, name
    assert listed == {p.name for p in folder.iterdir() if p.name != "SHA256SUMS"}


def freeze_check(baseline):
    from verify import manifest
    from lab import PIN

    folder = ROOT / "evidence/freeze"
    hold = ROOT / "evidence/release"
    verify_evidence_hashes(hold)
    verify_evidence_hashes(folder)
    runtime = manifest()
    for path, hashes in ((folder, runtime), (hold, baseline["runtime_sha256"])):
        recorded = (path / "runtime.sha256").read_text(encoding="ascii").splitlines()
        assert recorded == [f"{v}  {k}" for k, v in sorted(hashes.items())], path
    assert runtime.keys() == baseline["runtime_sha256"].keys()
    assert {k for k in runtime if runtime[k] != baseline["runtime_sha256"][k]} == {"failures.py"}

    def load(path):
        return json.loads(path.read_bytes())

    previous = load(hold / "cycle-1.json")
    assert previous["runtime_sha256"] == baseline["runtime_sha256"]
    assert previous["results"]["F04-2"]["status"] == "FAIL"
    accepted = {k: v["status"] for k, v in baseline["results"].items()}
    report = load(folder / "comparison.json")
    repeats = ("F04", "F04-2", "F04-3")
    for filename in ("trial", "cycle-1", "cycle-2"):
        path = folder / (filename + ".json")
        run = load(path)
        assert run["runtime_sha256"] == runtime, filename
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        log = (folder / (filename + ".log")).read_text(encoding="utf-8")
        assert digest in log and all(f"{router} BGP OK" in log for router in ROUTERS)
        results = run["results"]
        if filename == "trial":
            assert set(results) == {*repeats, "OOB4", "OOB4-2", "OOB4-3", "F05"}
            assert all(test["status"] == "PASS" for test in results.values())
        else:
            assert set(results) == set(accepted)
            changes = {k: [accepted[k], v["status"]] for k, v in results.items() if v["status"] != accepted[k]}
            entry = report[filename]
            assert entry["changed_ids"] == changes and entry["json_sha256"] == digest
            assert entry["statuses"] == dict(Counter(v["status"] for v in results.values()))
            assert "after_destroy_instances=0" in log and "verify_exit=1" in log
            assert len(entry["before"]) == 16 and entry["before"].keys() == entry["after"].keys()
            assert set(entry["before"].values()).isdisjoint(entry["after"].values())
            env = results["A01"]["evidence"]["environment"]
            assert PIN in json.loads(env["image"]) and set(env["running"].values()) == {env["image_id"]}
        assert results["F05"]["status"] == "PASS"
        for key in repeats:
            test = results[key]
            if test["status"] == "PASS":
                e = test["evidence"]
                assert e["client_drained"]["member"] == "eth1" and e["original"] == e["restored_flags"]
                assert len(e["udp"]) == 2
                for flow in e["udp"]:
                    phase = flow["phases"]["client_only"]
                    assert phase["members"] == {"eth1": phase["sent"], "eth2": 0} and phase["sent"] >= 20
                    assert flow["sent"] == flow["unique"] == flow["tx_success"] == sum(x["sent"] for x in flow["phases"].values())
                    assert flow["loss"] == flow["duplicates"] == 0 and not flow["errors"] and not any(flow["drops"].values())
                    assert flow["wire_matches_app"] and flow["tx_interval_ms"]["p99"] <= 5 and flow["max_tx_interval_ms"] < 40
                    assert min(flow["phases"]["after"]["members"].values()) > 0
    assert report["cycle-1"]["after"] == report["cycle-2"]["before"]
    print("OK: runtime freeze, F04 trial and two independent full deployments.")


def final_check(baseline):
    from verify import exact, ead_ok
    from traffic import ready_mac
    from qos import valid_load
    from probes import tlv
    from lab import PIN
    folder = ROOT / "evidence/final"
    report = (ROOT / "docs/acceptance.md").read_text(encoding="utf-8")
    matrix = (ROOT / "docs/requirements.md").read_text(encoding="utf-8")
    verify_evidence_hashes(folder)
    raw = (folder / "final.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() in report
    run = json.loads(raw)
    freeze_check(run)
    expected = set(baseline) | {"A07", "B11", "LACP1", "LACP7", "MH-A", "MH-W", "OOB5",
                                "F04-2", "F04-3", "OOB4-2", "OOB4-3"}
    data = run["results"]
    assert set(data) == expected, expected ^ set(data)
    for code, result in data.items():
        assert f"| {code} | {result['status']} |" in report, code
        e = result["evidence"]
        if not isinstance(e, dict) or "udp" not in e:
            continue
        assert len(e["udp"]) == 2
        for f in e["udp"]:
            phases = list(f["phases"].values())
            assert phases[0]["first"] == 0 and phases[-1]["past_last"] == f["sent"]
            assert all(a["past_last"] == b["first"] for a, b in zip(phases, phases[1:]))
            assert f["sent"] == sum(x["sent"] for x in phases) == f["tx_success"] + len(f["errors"])
            assert f["sent"] - f["unique"] == f["loss"] == len(set(f["lost_seq"])) == len(f["lost_tx_ms"])
            assert f["loss"] == sum(x["lost"] for x in phases)
            assert f["duplicates"] == sum(x["duplicate_copies"] for x in phases)
            assert not any(f["drops"].values())
            if code.startswith("F04") and result["status"] == "PASS":
                assert not (f["loss"] or f["duplicates"] or f["errors"]) and f["wire_matches_app"]
                assert all(x["sent"] > 0 for x in phases) and f["tx_interval_ms"]["p99"] <= 5
    totals = Counter(x["status"] for x in data.values())
    for name in ("PASS", "FAIL", "BLOCKED", "NOT TESTED"):
        assert f"{totals[name]} {name}" in report
    def evidence(code):
        return data[code]["evidence"]
    env = evidence("A01")["environment"]
    assert PIN in json.loads(env["image"]) and set(env["running"].values()) == {env["image_id"]}
    assert "EVPN Multihoming All-Active" in matrix and "MLAG" in matrix and "MC05" in matrix
    paths = evidence("A07")["seq_outer_sport"]
    a, b = paths["leaf-3/eth1"], paths["leaf-3/eth2"]
    assert a == paths["spine-1/eth3"] and b == paths["spine-2/eth3"] and a and b
    assert sorted(i for i, _ in a+b) == list(range(128)) and exact(evidence("A07")["application"])
    assert ready_mac(evidence("MH04")) and ead_ok(evidence("MH03")["1"])
    for key in ("LACP1", "LACP7"):
        for sides in evidence(key)["packets"].values():
            for packet in sides.values():
                frame = bytes.fromhex(packet["frame_hex"])
                assert packet["actor"] == tlv(frame, 16, 1) and packet["partner"] == tlv(frame, 36, 2)
    if data["Q02"]["status"] == "PASS":
        assert valid_load(evidence("Q02")["normal"], False) and valid_load(evidence("Q02")["reversed"], True)
    assert evidence("F05")["initial"] == evidence("F05")["final"]
    print(f"OK: {len(NODES)} nodes, {len(LINKS)} links, diagrams, links, {len(baseline)} historical and "
          f"{len(data)} Final Hardening results, packet counts, LACP and QoS.")


if __name__ == "__main__":
    check()
