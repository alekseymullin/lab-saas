"""Addressing, cabling and service placement. No third-party dependencies."""
LAB = "saas26"
IMAGE = "quay.io/frrouting/frr:10.7.1"
SPINES = ["spine-1", "spine-2"]
LEAVES = [f"leaf-{i}" for i in range(1, 5)]
ROUTERS = SPINES + LEAVES
NUM = dict(zip(ROUTERS, [1, 2, 11, 12, 13, 14]))
LO = {n: f"10.255.0.{i}" for n, i in NUM.items()}
OOB = {n: f"172.29.99.{i}" for n, i in NUM.items()}
AS = {n: 65100 if n in SPINES else 65200 + NUM[n] - 10 for n in ROUTERS}
VRFS = {"RED": (1001, 50001, 901), "BLUE": (1002, 50002, 902)}
# VLAN: tenant, subnet, L2VNI (0 = local dual-chassis segment)
SERVICES = {110: ("RED", 10, 10110), 120: ("RED", 20, 10120),
            210: ("BLUE", 10, 10210), 220: ("BLUE", 20, 0), 230: ("BLUE", 30, 10230)}
# host: VID, last octet, attachment(s) in server NIC order
HOSTS = {
    "srv-1": (110, 11, ["leaf-1:eth3", "leaf-2:eth3"]),
    "srv-2": (110, 12, ["leaf-3:eth4"]),
    "srv-3": (120, 13, ["leaf-4:eth4"]),
    "srv-4": (110, 14, ["leaf-1:eth4"]),
    "srv-5": (210, 11, ["leaf-1:eth5"]),
    "srv-6": (210, 16, ["leaf-3:eth5"]),
    "srv-7": (220, 17, ["leaf-3:eth3", "leaf-4:eth3"]),
    "srv-8": (230, 18, ["leaf-4:eth5"]),
}
NODES = ROUTERS + list(HOSTS) + ["outside", "ops"]
IP = {h: f"10.10.{SERVICES[v][1]}.{x}" for h, (v, x, _) in HOSTS.items()}
IP["outside"] = "198.51.100.2"
MAC = {h: f"02:26:00:00:00:{i:02x}" for i, h in enumerate(HOSTS, 1)}
ES_MAC = "02:aa:00:00:00:01"
ESI = "03:" + ES_MAC + ":00:00:01"
MC_MAC = "02:aa:00:00:00:07"
FABRIC = []
for i, s in enumerate(SPINES):
    for j, l in enumerate(LEAVES):
        k = i * 8 + j * 2
        FABRIC.append((s, f"eth{j+1}", f"10.0.0.{k}", l, f"eth{i+1}", f"10.0.0.{k+1}"))
LINKS = [(f"{s}:{a}", f"{l}:{b}", 9216) for s, a, _, l, b, _ in FABRIC]
LINKS += [(p, f"{h}:eth{i}", 9004 if h == "srv-4" else 9000)
          for h, (_, _, ports) in HOSTS.items() for i, p in enumerate(ports, 1)]
LINKS += [("leaf-3:peer0", "leaf-4:peer0", 9216), ("leaf-4:edge0", "outside:eth1", 9000)]
LINKS += [(f"{r}:oob0", f"ops:eth{i}", 1500) for i, r in enumerate(ROUTERS, 1)]


def uplinks(n):
    for s, a, x, l, b, y in FABRIC:
        if n == s:
            yield a, x, l, y
        if n == l:
            yield b, y, s, x


def access(n):
    return [(v, p.split(":")[1], h) for h, (v, _, ps) in HOSTS.items()
            for p in ps if p.startswith(n + ":")]


def gateway_mac(v):
    return f"02:26:aa:00:{v // 256:02x}:{v % 256:02x}"

# Applied only within the six managed router netns.
HASH_POLICY = 1
TUNNEL_MARK = "0x100/0x100"
SECOND_PORT = {"leaf-2", "leaf-4"}
QOS = ("leaf-1", "eth1")
QOS_CLASSES = (("1:10", "0xb8", 0), ("1:20", "0x00", 2))
