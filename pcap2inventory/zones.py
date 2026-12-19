"""Draft an IEC 62443-3-2 zones-and-conduits model from observed roles and traffic.

This is a *starting point* for a zone and conduit drawing, built the way many
assessments begin: group assets by function (Purdue-style level), split by
subnet where one function lives in several networks, then list every path
between zones as a conduit. The real model comes out of a risk assessment.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .analyzer import Inventory

ZONE_TEMPLATES = {
    # template key: (name, level, purpose)
    "basic_control": ("Basic control", 1,
                      "Controllers and field devices that run the physical process (Purdue levels 0-1)."),
    "building": ("Building automation", 1,
                 "Building management controllers and their workstation (HVAC, lighting, access)."),
    "supervisory": ("Supervisory control", 2,
                    "HMIs, SCADA servers and engineering workstations that watch and change the process (level 2)."),
    "operations": ("Site operations", 3,
                   "Historians, OPC/data servers and site infrastructure services (level 3)."),
    "enterprise": ("Enterprise IT", 4, "Business IT systems (level 4). Normally reaches OT only through a DMZ."),
    "external": ("External / internet", 5, "Addresses outside the site. Not a zone you own."),
}

ROLE_TEMPLATE = {
    "Field device / remote I/O": "basic_control",
    "Controller (PLC / RTU / IED)": "basic_control",
    "Building automation controller": "building",
    "Building automation workstation": "building",
    "HMI / SCADA server": "supervisory",
    "Engineering workstation": "supervisory",
    "OPC UA / data server": "operations",
    "Historian / database server": "operations",
    "Infrastructure server (DNS / NTP / directory)": "operations",
    "IT host": "enterprise",
    "External / internet host": "external",
}


@dataclass
class Zone:
    id: str
    name: str
    template: str
    level: int
    purpose: str
    assets: list[str] = field(default_factory=list)
    subnets: list[str] = field(default_factory=list)


@dataclass
class Conduit:
    id: str
    zone_a: str
    zone_b: str
    protocols: Counter = field(default_factory=Counter)  # "Modbus/TCP tcp/502" -> conversations
    directions: set[str] = field(default_factory=set)  # "Z2 -> Z1"
    conversations: int = 0
    packets: int = 0
    ops: Counter = field(default_factory=Counter)
    cleartext: set[str] = field(default_factory=set)
    remote_access: set[str] = field(default_factory=set)
    pairs: set[tuple[str, str]] = field(default_factory=set)


def build_zones(inv: Inventory) -> None:
    assets = inv.assets
    # 1. place assets with a known role into a template, split by subnet
    # layer-2 only devices (no IP) borrow the subnet of their VLAN
    vlan_votes: dict[int, Counter] = defaultdict(Counter)
    for a in assets.values():
        if a.subnet and not a.is_external and not a.is_router:
            for v in a.vlans:
                vlan_votes[v][a.subnet] += 1

    def subnet_of(a) -> str | None:
        if a.subnet:
            return a.subnet
        for v in sorted(a.vlans):
            if vlan_votes.get(v):
                return vlan_votes[v].most_common(1)[0][0]
        return None

    groups: dict[tuple[str, str | None], list[str]] = defaultdict(list)
    pending: list[str] = []
    for a in inv.asset_list():
        tpl = ROLE_TEMPLATE.get(a.role)
        if tpl is None:
            if not a.is_router:
                pending.append(a.key)
            continue
        groups[(tpl, None if tpl == "external" else subnet_of(a))].append(a.key)

    # 2. unknown or network devices follow the most common zone of their subnet
    subnet_votes: dict[str, Counter] = defaultdict(Counter)
    for (tpl, subnet), keys in groups.items():
        if subnet:
            subnet_votes[subnet][tpl] += len(keys)
    unassigned = []
    for key in pending:
        a = assets[key]
        sn = subnet_of(a)
        votes = subnet_votes.get(sn or "")
        if votes:
            tpl = votes.most_common(1)[0][0]
            groups[(tpl, sn)].append(key)
            a.evidence.append("Zone follows the other devices in its subnet")
        else:
            unassigned.append(key)

    # 3. name zones; number them by level
    by_tpl: dict[str, list[tuple[str | None, list[str]]]] = defaultdict(list)
    for (tpl, subnet), keys in groups.items():
        by_tpl[tpl].append((subnet, keys))
    zones: list[Zone] = []
    order = sorted(by_tpl, key=lambda t: (ZONE_TEMPLATES[t][1] if t != "external" else 9, t))
    for tpl in order:
        name, level, purpose = ZONE_TEMPLATES[tpl]
        parts = sorted(by_tpl[tpl], key=lambda x: x[0] or "")
        for i, (subnet, keys) in enumerate(parts):
            zname = name
            if len(parts) > 1:
                zname = f"{name} {chr(ord('A') + i)}"
            z = Zone(id="", name=zname, template=tpl, level=level, purpose=purpose, assets=sorted(keys),
                     subnets=[subnet] if subnet else [])
            zones.append(z)
    if unassigned:
        zones.append(Zone(id="", name="Unassigned", template="unassigned", level=-1,
                          purpose="Devices that could not be placed. Decide their zone on site.", assets=unassigned))
    for i, z in enumerate(zones, 1):
        z.id = f"Z{i}"
        for key in z.assets:
            assets[key].zone = z.id
    inv.zones = zones

    # 4. conduits: every conversation that crosses a zone boundary
    zmap = {z.id: z for z in zones}
    conduits: dict[tuple[str, str], Conduit] = {}
    for c in inv.conversations:
        za, zb = assets[c.client].zone, assets[c.server].zone
        if not za or not zb or za == zb:
            continue
        key = tuple(sorted((za, zb), key=lambda z: int(z[1:])))
        cd = conduits.get(key)
        if cd is None:
            cd = conduits[key] = Conduit(id="", zone_a=key[0], zone_b=key[1])
        label = f"{c.protocol} {c.transport}/{c.port}" if c.transport else c.protocol
        cd.protocols[label] += 1
        cd.directions.add(f"{za} -> {zb}")
        cd.conversations += 1
        cd.packets += c.packets
        cd.ops.update(c.ops)
        cd.pairs.add((c.client, c.server))
        if c.cleartext and c.category in ("remote_access", "file_transfer", "web", "management"):
            cd.cleartext.add(c.protocol)
        if c.category == "remote_access":
            cd.remote_access.add(c.protocol)
    out = sorted(conduits.values(), key=lambda cd: (int(cd.zone_a[1:]), int(cd.zone_b[1:])))
    for i, cd in enumerate(out, 1):
        cd.id = f"C{i}"
    inv.conduits = out
    inv.zone_index = zmap
