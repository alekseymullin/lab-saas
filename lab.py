#!/usr/bin/env python3
"""Operate only the saas26 topology on a dedicated Linux VM."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import shlex
import subprocess as sp
import sys
import time
from inventory import (IMAGE, LAB, NODES, ROUTERS, SPINES, LEAVES, LO, uplinks)
from render import ROOT

TOPO = ROOT / "fabric.clab.yml"
PREFIX = f"clab-{LAB}-"
PIDS = {}
PIN = "quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2"


def run(args, *, check=True, timeout=60, stdin=None):
    cmd = list(map(str, args))
    p = sp.run(cmd, input=stdin, text=True, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"{shlex.join(cmd)} [rc={p.returncode}]\n{p.stdout[-3200:]}")
    return p.stdout.strip()


def container(n):
    if n not in NODES:
        raise ValueError(n)
    return PREFIX + n


def inspect_nodes(allow_missing=False):
    PIDS.clear()
    rows = [json.loads(line) for line in run(["docker", "ps", "-a", "--format", "json", "--filter",
                                               "name=" + PREFIX]).splitlines()]
    names = [row["Names"] for row in rows if row["Names"].startswith(PREFIX)]
    if not names and allow_missing:
        return
    if not names:
        raise RuntimeError("Lab not deployed")
    for d in json.loads(run(["docker", "inspect", *names])):
        n = d["Name"].removeprefix("/" + PREFIX)
        labels = d["Config"]["Labels"]
        if (n not in NODES or labels.get("saas.owner") != LAB or
                labels.get("containerlab") != LAB or d["HostConfig"]["NetworkMode"] != "none"):
            raise RuntimeError(f"Unmanaged collision: {d['Name']}")
        pid = d["State"]["Pid"]
        if pid > 1 and os.readlink(f"/proc/{pid}/ns/net") != os.readlink("/proc/1/ns/net"):
            PIDS[n] = pid
        elif not allow_missing:
            raise RuntimeError(f"Invalid netns: {n}")
    if not allow_missing and set(PIDS) != set(NODES):
        raise RuntimeError(f"Missing nodes: {set(NODES) - set(PIDS)}")


def nsargs(n, *args):
    pid = PIDS[n]
    if pid <= 1 or os.readlink(f"/proc/{pid}/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("Invalid network namespace")
    return ["nsenter", "-t", str(pid), "-n", "--", *map(str, args)]


def ns(n, *args, **kw):
    return run(nsargs(n, *args), **kw)


def vty(n, *cmds, **kw):
    return run(["docker", "exec", container(n), "vtysh", *(w for c in cmds for w in ["-c", c])], **kw)


def parallel(fn, nodes):
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(fn, nodes))


def setup(n):
    ns(n, "bash", ROOT / "configs" / n / "linux.sh")


def start(n):
    run(["docker", "exec", container(n), "touch", "/etc/frr/vtysh.conf"])
    for name in ("daemons", "frr.conf"):
        run(["docker", "cp", ROOT / "configs" / n / name, container(n) + ":/etc/frr/" + name])
    run(["docker", "exec", container(n), "chown", "frr:frr", "/etc/frr/daemons", "/etc/frr/frr.conf"])
    run(["docker", "exec", container(n), "vtysh", "-C", "-f", "/etc/frr/frr.conf"])
    run(["docker", "exec", "-d", container(n), "sh", "-c",
         "exec /usr/lib/frr/docker-start >/tmp/frr.log 2>&1"])
    if n in LEAVES[2:]:
        run(["docker", "cp", ROOT / "configs" / "peer-guard.sh", container(n) + ":/tmp/peer-guard.sh"])
        run(["docker", "exec", "-d", container(n), "bash", "/tmp/peer-guard.sh", n])


def neighbors(n, af):
    d = json.loads(vty(n, f"show bgp {af} summary json"))
    return d["peers"] if "peers" in d else next(v["peers"] for v in d.values()
                                              if isinstance(v, dict) and "peers" in v)


def session_check(n):
    expected = {"ipv4 unicast": {y for *_, y in uplinks(n)},
                "l2vpn evpn": {LO[p] for p in (LEAVES if n in SPINES else SPINES)}}
    for af, wanted in expected.items():
        peers = neighbors(n, af)
        if set(peers) != wanted or any(p["state"] != "Established" for p in peers.values()):
            return False
    return True


def wait_ready(seconds=90):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if all(parallel(session_check, ROUTERS)):
                print("All 8 fabric eBGP and 8 iBGP EVPN sessions established", flush=True)
                return
        except (RuntimeError, ValueError, KeyError, StopIteration):
            pass
        time.sleep(2)
    raise RuntimeError("BGP convergence timeout. Inspect vtysh, /tmp/frr.log and bridge state.")


def up():
    if run(["docker", "ps", "-aq", "--filter", "name=" + PREFIX]):
        raise RuntimeError("Lab name in use. Inspect before re-deployment.")
    run([sys.executable, ROOT / "render.py", "--check"])
    if sys.version_info < (3, 12) or not hasattr(os, "setns"):
        raise RuntimeError("Python 3.12+ with os.setns required")
    for tool in ("bash", "sysctl", "containerlab", "ip", "bridge", "tc", "ping", "nsenter", "tcpdump", "docker"):
        if not __import__("shutil").which(tool):
            raise RuntimeError(f"Missing {tool}")
    if not run(["docker", "images", "-q", IMAGE]):
        print(run(["docker", "pull", IMAGE], timeout=480))
    digest = run(["docker","image","inspect",IMAGE,"--format","{{json .RepoDigests}}"])
    if PIN not in json.loads(digest):
        raise RuntimeError(f"Image differs from validated amd64 release: {digest}")
    print(run(["containerlab", "deploy", "-t", TOPO], timeout=300)[-400:], flush=True)
    inspect_nodes()
    parallel(setup, NODES)
    parallel(start, ROUTERS)
    print("Network namespaces configured. Waiting for FRR.", flush=True)
    wait_ready()
    time.sleep(15)
    for n in ROUTERS:
        print(n, vty(n, "show version").splitlines()[0])
        errors = run(["docker", "exec", container(n), "grep", "-Ei",
                      "unknown command|failed to apply|configuration failed|no such command|ambiguous command|could not process",
                      "/tmp/frr.log"], check=False)
        if errors:
            raise RuntimeError(f"{n}: {errors}")


def main():
    os.chdir(ROOT)
    if os.geteuid() != 0:
        raise SystemExit("Use sudo python3 lab.py ...")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["up", "down", "status", "ns", "vty", "restore"])
    p.add_argument("args", nargs=argparse.REMAINDER)
    command = p.parse_args()
    action, args = command.action, command.args
    if action == "up":
        up()
    elif action == "down":
        inspect_nodes(allow_missing=True)
        if run(["docker", "ps", "-aq", "--filter", "name=" + PREFIX]):
            print(run(["containerlab", "destroy", "-t", TOPO], timeout=180)[-800:])
    else:
        inspect_nodes()
        if action == "ns":
            os.execvp("nsenter", nsargs(*args))
        elif action == "vty":
            print(vty(*args))
        elif action == "status":
            for n in ROUTERS:
                print(n, "BGP OK" if session_check(n) else "check BGP")
        elif action == "restore":
            from failures import restore
            restore()


if __name__ == "__main__":
    main()
