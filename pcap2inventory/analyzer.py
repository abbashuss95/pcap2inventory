"""Turn decoded packets into assets and conversations.

This is the passive-discovery core. It reads every frame once and keeps only
aggregates, so memory use grows with the number of devices, not packets.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from . import oui
from .decode import TCP_RST, TCP_SYN, Packet, decode
from .pcapread import read_frames
from .protocols import classify
from .protocols.registry import PROTOCOLS

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
# Addresses that belong to a site network. Anything else (including the documentation
# ranges used in the demo capture) is treated as outside the site.
SITE_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8",
    "fc00::/7", "fe80::/10", "::1/128",
)]


@dataclass
class Asset:
    key: str
    id: str = ""
    ip: str | None = None
    mac: str | None = None
    vendor: str | None = None
    names: dict[str, str] = field(default_factory=dict)
    vlans: set[int] = field(default_factory=set)
    first_seen: float | None = None
    last_seen: float | None = None
    packets_sent: int = 0
    packets_recv: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    served: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))  # protocol -> "tcp/502"
    served_peers: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    client_peers: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    ops_out: Counter = field(default_factory=Counter)  # (protocol, op) initiated by this asset
    ops_in: Counter = field(default_factory=Counter)  # (protocol, op) received by this asset
    l2_protocols: set[str] = field(default_factory=set)
    identity: dict = field(default_factory=dict)
    mac_note: str | None = None
    is_router: bool = False
    router_ips: set[str] = field(default_factory=set)
    unanswered: set[str] = field(default_factory=set)  # "ip tcp/23" attempts that got no answer
    # filled in by roles / zones
    role: str = "Unknown"
    level: int | None = None
    confidence: str = "low"
    evidence: list[str] = field(default_factory=list)
    zone: str | None = None

    @property
    def name(self) -> str:
        for src in ("profinet", "lldp", "dhcp", "dns", "enip", "modbus"):
            if src in self.names:
                name = self.names[src]
                # show host names without the domain: "hmi-01.plant.example" -> "hmi-01"
                if src == "dns" and "." in name and not name.replace(".", "").isdigit():
                    return name.split(".", 1)[0]
                return name
        return ""

    @property
    def label(self) -> str:
        return self.name or self.ip or self.mac or self.key

    @property
    def is_external(self) -> bool:
        if not self.ip:
            return False
        try:
            addr = ipaddress.ip_address(self.ip)
        except ValueError:
            return False
        return not any(addr in net for net in SITE_NETWORKS)

    @property
    def subnet(self) -> str | None:
        if not self.ip:
            return None
        try:
            addr = ipaddress.ip_address(self.ip)
        except ValueError:
            return None
        prefix = 24 if addr.version == 4 else 64
        return str(ipaddress.ip_network(f"{self.ip}/{prefix}", strict=False))

    def all_protocols(self) -> set[str]:
        return set(self.served) | set(self.client_peers) | self.l2_protocols


@dataclass
class Conversation:
    client: str
    server: str
    protocol: str
    transport: str | None
    port: int | None
    packets: int = 0
    bytes: int = 0
    first_seen: float | None = None
    last_seen: float | None = None
    ops: Counter = field(default_factory=Counter)
    details: Counter = field(default_factory=Counter)
    method: str = "port"
    answered: bool = False  # the server side replied (SYN-ACK, data or a UDP reply), so the service is real

    @property
    def category(self) -> str:
        info = PROTOCOLS.get(self.protocol)
        return info.category if info else "other"

    @property
    def cleartext(self) -> bool:
        info = PROTOCOLS.get(self.protocol)
        return bool(info and info.cleartext)


@dataclass
class CaptureStats:
    files: list[str] = field(default_factory=list)
    frames: int = 0
    decoded: int = 0
    classified: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    linktypes: Counter = field(default_factory=Counter)
    protocols: Counter = field(default_factory=Counter)

    @property
    def duration(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return max(0.0, self.last_ts - self.first_ts)


@dataclass
class Inventory:
    assets: dict[str, Asset]
    conversations: list[Conversation]
    stats: CaptureStats
    zones: list = field(default_factory=list)
    conduits: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    zone_index: dict = field(default_factory=dict)

    def asset_list(self) -> list[Asset]:
        return sorted(self.assets.values(), key=_asset_sort_key)


def _asset_sort_key(a: Asset):
    if a.ip:
        try:
            ip = ipaddress.ip_address(a.ip)
            return (0, ip.version, int(ip), "")
        except ValueError:
            pass
    return (1, 0, 0, a.key)


def _is_broadcast(pkt_ip: str | None, mac: str | None) -> bool:
    if mac == BROADCAST_MAC or (mac and int(mac[0:2], 16) & 0x01):
        return True
    if not pkt_ip:
        return False
    try:
        addr = ipaddress.ip_address(pkt_ip)
    except ValueError:
        return True
    return addr.is_multicast or addr.is_unspecified or pkt_ip == "255.255.255.255" or pkt_ip.endswith(".255")


def _flow_key(t: tuple) -> tuple:
    a, b = (t[0], t[1]), (t[2], t[3])
    return (a, b) if a <= b else (b, a)


class Analyzer:
    """Accumulates packets from one or more capture files."""

    def __init__(self) -> None:
        self.stats = CaptureStats()
        self.assets: dict[str, Asset] = {}
        self.convs: dict[tuple, Conversation] = {}
        self.syn_clients: set[tuple] = set()
        self.first_speaker: dict[tuple, tuple] = {}
        self.announced: set[tuple] = set()  # (asset, protocol, "udp/47808") learnt from broadcasts
        self.broadcast_used: set[tuple] = set()  # (asset, protocol) used only towards broadcast addresses
        self.mac_ip_pairs: Counter = Counter()
        self.arp: dict[str, str] = {}  # ip -> mac (authoritative)
        self.mac_l2: dict[str, dict] = defaultdict(lambda: {"protocols": set(), "names": {}, "ops": Counter(),
                                                            "vlans": set(), "first": None, "last": None,
                                                            "packets": 0, "bytes": 0})
        self.mac_vlans: dict[str, set[int]] = defaultdict(set)
        self.dns_names: dict[str, str] = {}
        self.dhcp_names: dict[str, str] = {}  # mac -> hostname

    # ------------------------------------------------------------------ input

    def add_file(self, path: str | Path, progress=None, every: int = 250_000) -> None:
        """Read one capture. `progress(frames)` is called every `every` packets for long files."""
        self.stats.files.append(Path(path).name)
        for frame in read_frames(path):
            self.stats.frames += 1
            if progress and self.stats.frames % every == 0:
                progress(self.stats.frames)
            self.stats.linktypes[frame.linktype] += 1
            pkt = decode(frame)
            if pkt is None:
                continue
            self.stats.decoded += 1
            self.add_packet(pkt)

    def add_packet(self, pkt: Packet) -> None:
        st = self.stats
        if pkt.ts:
            st.first_ts = pkt.ts if st.first_ts is None else min(st.first_ts, pkt.ts)
            st.last_ts = pkt.ts if st.last_ts is None else max(st.last_ts, pkt.ts)
        if pkt.src_mac and pkt.vlan is not None:
            self.mac_vlans[pkt.src_mac].add(pkt.vlan)

        hit = classify(pkt)
        if hit:
            st.classified += 1
            st.protocols[hit.protocol] += 1

        if pkt.src_ip is None:
            self._add_l2(pkt, hit)
            return

        if pkt.src_ip in ("0.0.0.0", "::"):  # DHCP and other address-less senders
            if hit:
                self._identity(hit, pkt)
            return

        # remember which MAC carried which IP (resolved later, routers excluded)
        if pkt.src_mac and oui.is_unicast_mac(pkt.src_mac):
            self.mac_ip_pairs[(pkt.src_mac, pkt.src_ip)] += 1
        if pkt.dst_mac and oui.is_unicast_mac(pkt.dst_mac) and not _is_broadcast(pkt.dst_ip, None):
            self.mac_ip_pairs[(pkt.dst_mac, pkt.dst_ip)] += 1

        src = self._asset(pkt.src_ip)
        self._touch(src, pkt.ts)
        src.packets_sent += 1
        src.bytes_sent += pkt.length
        dst_bcast = _is_broadcast(pkt.dst_ip, pkt.dst_mac)
        dst = None
        if not dst_bcast:
            dst = self._asset(pkt.dst_ip)
            self._touch(dst, pkt.ts)
            dst.packets_recv += 1
            dst.bytes_recv += pkt.length

        if pkt.transport == "tcp" and pkt.is_syn:
            self.syn_clients.add((pkt.src_ip, pkt.sport, pkt.dst_ip, pkt.dport))

        if not hit:
            return
        self._identity(hit, pkt)

        # decide who is the client
        fwd = (pkt.src_ip, pkt.sport, pkt.dst_ip, pkt.dport)
        rev = (pkt.dst_ip, pkt.dport, pkt.src_ip, pkt.sport)
        if fwd in self.syn_clients:
            src_is_client = True
        elif rev in self.syn_clients:
            src_is_client = False
        elif hit.server_is_dst is not None:
            src_is_client = hit.server_is_dst
        else:
            # symmetric ports (NTP 123<->123, BACnet 47808<->47808): the first speaker is the client
            first = self.first_speaker.setdefault(_flow_key(fwd), fwd)
            src_is_client = first == fwd

        if dst is None:  # broadcast / multicast: only learn what the sender is
            if src_is_client:
                src.client_peers[hit.protocol]  # noqa: B018 - touch to register usage
                self.broadcast_used.add((src.key, hit.protocol))
                if hit.op:
                    src.ops_out[(hit.protocol, hit.op)] += 1
            else:
                src.served[hit.protocol].add(f"{hit.transport}/{hit.server_port}")
                self.announced.add((src.key, hit.protocol, f"{hit.transport}/{hit.server_port}"))
            return

        client, server = (src, dst) if src_is_client else (dst, src)
        port = hit.server_port
        if not src_is_client and hit.server_is_dst is True:
            port = pkt.sport  # SYN said otherwise: trust the handshake
        elif src_is_client and hit.server_is_dst is False:
            port = pkt.dport
        key = (client.key, server.key, hit.protocol, hit.transport, port)
        conv = self.convs.get(key)
        if conv is None:
            conv = self.convs[key] = Conversation(client.key, server.key, hit.protocol, hit.transport, port)
        conv.packets += 1
        conv.bytes += pkt.length
        conv.first_seen = pkt.ts if conv.first_seen is None else min(conv.first_seen, pkt.ts)
        conv.last_seen = pkt.ts if conv.last_seen is None else max(conv.last_seen, pkt.ts)
        if hit.method == "payload":
            conv.method = "payload"
        if hit.op and src_is_client:
            conv.ops[hit.op] += 1
            client.ops_out[(hit.protocol, hit.op)] += 1
            server.ops_in[(hit.protocol, hit.op)] += 1
        if hit.detail and src_is_client:
            conv.details[(hit.op, hit.detail)] += 1

        # a reply from the server proves the service exists; a TCP reset or silence does not
        if not src_is_client and not (pkt.transport == "tcp" and pkt.tcp_flags & TCP_RST
                                      and not pkt.tcp_flags & TCP_SYN):
            conv.answered = True

        server.served[hit.protocol].add(f"{hit.transport}/{port}")
        server.served_peers[hit.protocol].add(client.key)
        client.client_peers[hit.protocol].add(server.key)

    # ------------------------------------------------------------------ helpers

    def _asset(self, ip: str) -> Asset:
        a = self.assets.get(ip)
        if a is None:
            a = self.assets[ip] = Asset(key=ip, ip=ip)
        return a

    @staticmethod
    def _touch(a: Asset, ts: float) -> None:
        if ts:
            a.first_seen = ts if a.first_seen is None else min(a.first_seen, ts)
            a.last_seen = ts if a.last_seen is None else max(a.last_seen, ts)

    def _identity(self, hit, pkt: Packet) -> None:
        if not hit.identity:
            return
        ident = dict(hit.identity)
        if "dns_names" in ident:
            self.dns_names.update(ident["dns_names"])
            return
        if hit.identity_of == "client_mac" and pkt.src_mac:
            self.dhcp_names[pkt.src_mac] = ident.get("hostname", "")
            return
        if hit.identity_of == "src" and pkt.src_ip is None and "arp_ip" in ident:
            if oui.is_unicast_mac(ident["arp_mac"]):
                self.arp.setdefault(ident["arp_ip"], ident["arp_mac"])
            return
        ip = pkt.src_ip if hit.identity_of == "src" else pkt.dst_ip
        if not ip or ip not in self.assets:
            return
        target = self.assets[ip].identity
        for k, v in ident.items():
            target.setdefault(k, v)

    def _add_l2(self, pkt: Packet, hit) -> None:
        if hit and hit.protocol == "ARP":
            if hit.identity:
                self._identity(hit, pkt)
            return
        if not pkt.src_mac or not hit:
            return
        info = self.mac_l2[pkt.src_mac]
        info["protocols"].add(hit.protocol)
        info["packets"] += 1
        info["bytes"] += pkt.length
        if pkt.vlan is not None:
            info["vlans"].add(pkt.vlan)
        if pkt.ts:
            info["first"] = pkt.ts if info["first"] is None else min(info["first"], pkt.ts)
            info["last"] = pkt.ts if info["last"] is None else max(info["last"], pkt.ts)
        if hit.op:
            info["ops"][(hit.protocol, hit.op)] += 1
        if hit.identity and hit.identity_of == "src":
            if "profinet_name" in hit.identity:
                info["names"]["profinet"] = hit.identity["profinet_name"]
            if "lldp_name" in hit.identity:
                info["names"]["lldp"] = hit.identity["lldp_name"]

    # ------------------------------------------------------------------ output

    def finish(self) -> Inventory:
        self._drop_unanswered()
        self._resolve_macs()
        for ip, name in self.dns_names.items():
            if ip in self.assets:
                self.assets[ip].names.setdefault("dns", name)
        for a in self.assets.values():
            if a.mac and a.mac in self.dhcp_names:
                a.names.setdefault("dhcp", self.dhcp_names[a.mac])
            ident = a.identity
            if ident.get("source", "").startswith("EtherNet/IP") and ident.get("product"):
                a.names.setdefault("enip", ident["product"])
            if a.mac:
                a.vendor = oui.vendor(a.mac)
                a.vlans |= self.mac_vlans.get(a.mac, set())
        self._merge_l2()
        self._merge_iso_tsap()
        return Inventory(self.assets, list(self.convs.values()), self.stats)

    def _drop_unanswered(self) -> None:
        """Forget services that never answered: a SYN met by a reset, or a request with no reply.

        Otherwise a port scan, or an HMI retrying a switched-off device, would show up as running Telnet, FTP...
        One-way protocols (syslog, SNMP traps) never answer and are kept.
        """
        one_way = {"Syslog", "SNMP"}
        dead = [k for k, c in self.convs.items() if not c.answered and c.protocol not in one_way]
        for k in dead:
            c = self.convs.pop(k)
            client, server = self.assets[c.client], self.assets[c.server]
            client.unanswered.add(f"{server.key} {c.transport}/{c.port}")
            for op, n in c.ops.items():
                for counter in (client.ops_out, server.ops_in):
                    counter[(c.protocol, op)] -= n
                    if counter[(c.protocol, op)] <= 0:
                        del counter[(c.protocol, op)]
        live = list(self.convs.values())
        for a in self.assets.values():
            for proto in list(a.served):
                ports = {f"{c.transport}/{c.port}" for c in live if c.server == a.key and c.protocol == proto}
                ports |= {pt for (k, p, pt) in self.announced if k == a.key and p == proto}
                if ports:
                    a.served[proto] = ports
                    a.served_peers[proto] = {c.client for c in live if c.server == a.key and c.protocol == proto}
                else:
                    a.served.pop(proto)
                    a.served_peers.pop(proto, None)
            for proto in list(a.client_peers):
                peers = {c.server for c in live if c.client == a.key and c.protocol == proto}
                if peers:
                    a.client_peers[proto] = peers
                elif (a.key, proto) in self.broadcast_used:
                    a.client_peers[proto] = set()  # broadcast-only usage such as BACnet Who-Is
                else:
                    a.client_peers.pop(proto)
        # addresses that never sent a packet and only appeared as targets of unanswered attempts are not devices
        targets = {c.server for c in live} | {c.client for c in live}
        for key in [k for k, a in self.assets.items()
                    if a.packets_sent == 0 and k not in targets and k not in self.arp]:
            del self.assets[key]

    def _merge_iso_tsap(self) -> None:
        """COTP connection setup on port 102 belongs to the S7 session that follows it."""
        for key, conv in list(self.convs.items()):
            if conv.protocol != "ISO-TSAP":
                continue
            s7key = None
            for proto in ("S7comm", "S7comm-plus"):
                k = (conv.client, conv.server, proto, conv.transport, conv.port)
                if k in self.convs:
                    s7key = k
                    break
            if s7key is None:
                continue
            target = self.convs[s7key]
            target.packets += conv.packets
            target.bytes += conv.bytes
            target.ops.update(conv.ops)
            target.details.update(conv.details)
            target.first_seen = min(x for x in (target.first_seen, conv.first_seen) if x is not None)
            del self.convs[key]
            for a, attr in ((self.assets[conv.server], "served"), (self.assets[conv.server], "served_peers"),
                            (self.assets[conv.client], "client_peers")):
                d = getattr(a, attr)
                still = any(c.protocol == "ISO-TSAP" and a.key in (c.client, c.server) for c in self.convs.values())
                if not still:
                    d.pop("ISO-TSAP", None)
            srv, cli = self.assets[conv.server], self.assets[conv.client]
            for (p, op), n in list(cli.ops_out.items()):
                if p == "ISO-TSAP":
                    cli.ops_out[(s7key[2], op)] += n
                    del cli.ops_out[(p, op)]
            for (p, op), n in list(srv.ops_in.items()):
                if p == "ISO-TSAP":
                    srv.ops_in[(s7key[2], op)] += n
                    del srv.ops_in[(p, op)]

    def _resolve_macs(self) -> None:
        mac_ips: dict[str, set[str]] = defaultdict(set)
        for (mac, ip), _n in self.mac_ip_pairs.items():
            mac_ips[mac].add(ip)
        routers = set()
        for mac, ips in mac_ips.items():
            subnets = {Asset(key=i, ip=i).subnet for i in ips}
            if len(ips) >= 4 or len(subnets) >= 2:
                routers.add(mac)
        for ip, a in self.assets.items():
            if ip in self.arp:
                a.mac = self.arp[ip]
                continue
            best = None
            for (mac, pip), n in self.mac_ip_pairs.items():
                if pip == ip and mac not in routers and (best is None or n > best[1]):
                    best = (mac, n)
            if best:
                a.mac = best[0]
            elif any(pip == ip for (_m, pip) in self.mac_ip_pairs):
                a.mac_note = "Seen only through a router: its own MAC address is not visible from this capture point"
        for mac in routers:
            owner = next((a for a in self.assets.values() if a.mac == mac), None)
            if owner:
                owner.is_router = True
                owner.router_ips = mac_ips[mac] - {owner.ip}
            else:
                key = f"mac:{mac}"
                self.assets[key] = Asset(key=key, mac=mac, is_router=True, router_ips=mac_ips[mac],
                                         vendor=oui.vendor(mac), vlans=set(self.mac_vlans.get(mac, set())))

    def _merge_l2(self) -> None:
        by_mac = {a.mac: a for a in self.assets.values() if a.mac}
        for mac, info in self.mac_l2.items():
            a = by_mac.get(mac)
            if a is None:
                key = f"mac:{mac}"
                a = self.assets[key] = Asset(key=key, mac=mac, vendor=oui.vendor(mac))
                a.first_seen, a.last_seen = info["first"], info["last"]
                a.packets_sent, a.bytes_sent = info["packets"], info["bytes"]
            a.l2_protocols |= info["protocols"]
            a.vlans |= info["vlans"]
            for k, v in info["names"].items():
                a.names.setdefault(k, v)
            a.ops_out.update(info["ops"])


def analyze(paths: list[str | Path] | str | Path, progress=None) -> Inventory:
    """Analyse one or more capture files and return a full inventory (roles, zones, findings)."""
    from .findings import find_issues
    from .roles import assign_roles
    from .zones import build_zones

    if isinstance(paths, (str, Path)):
        paths = [paths]
    an = Analyzer()
    for p in paths:
        an.add_file(p, progress)
    inv = an.finish()
    for i, a in enumerate(inv.asset_list(), 1):
        a.id = f"A{i:03d}"
    assign_roles(inv)
    build_zones(inv)
    find_issues(inv)
    return inv
