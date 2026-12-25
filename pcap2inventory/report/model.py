"""A plain-data view of an Inventory, shared by every output format."""

from __future__ import annotations

from datetime import datetime, timezone

from .. import __version__
from ..analyzer import Asset, Inventory
from ..findings import ATTACK_TITLES, OTCC_TITLES, SR_TITLES
from ..protocols.registry import PROTOCOLS
from ..roles import ROLE_HELP

DISCLAIMER = (
    "Roles, zones and conduits are suggestions from passive traffic analysis. "
    "Confirm them with people who know the site before using them in a design or an assessment."
)


def ts(t: float | None) -> str:
    if not t:
        return ""
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def identity_text(a: Asset) -> str:
    i = a.identity
    parts = []
    if i.get("product"):
        parts.append(i["product"])
    if i.get("product_code") and not i.get("product"):
        parts.append(i["product_code"])
    if i.get("vendor"):
        parts.append(f"vendor: {i['vendor']}")
    if i.get("firmware"):
        parts.append(f"firmware {i['firmware']}")
    if i.get("serial"):
        parts.append(f"serial {i['serial']}")
    if i.get("device_type"):
        parts.append(i["device_type"])
    if i.get("bacnet_device_instance") is not None:
        parts.append(f"BACnet device {i['bacnet_device_instance']}")
    if i.get("dnp3_address") is not None:
        parts.append(f"DNP3 address {i['dnp3_address']}")
    if i.get("modbus_unit_id") is not None:
        parts.append(f"Modbus unit {i['modbus_unit_id']}")
    if i.get("opcua_endpoint"):
        parts.append(i["opcua_endpoint"])
    if a.names.get("dns") and "." in a.names["dns"]:
        parts.append(f"DNS name {a.names['dns']}")
    return "; ".join(parts)


def asset_row(a: Asset, zone_names: dict[str, str]) -> dict:
    return {
        "id": a.id,
        "key": a.key,
        "name": a.name,
        "ip": a.ip or "",
        "mac": a.mac or "",
        "mac_vendor": a.vendor or "",
        "device_identity": identity_text(a),
        "vlans": ", ".join(str(v) for v in sorted(a.vlans)),
        "suggested_role": a.role,
        "role_meaning": ROLE_HELP.get(a.role, ""),
        "confidence": a.confidence,
        "evidence": " | ".join(a.evidence),
        "suggested_zone": f"{a.zone} {zone_names.get(a.zone, '')}".strip() if a.zone else "",
        "level": "" if a.level is None else a.level,
        "protocols_served": ", ".join(f"{p} ({', '.join(sorted(v))})" for p, v in sorted(a.served.items())),
        "protocols_used": ", ".join(sorted(set(a.client_peers) | a.l2_protocols)),
        "talks_to": len({k for v in a.client_peers.values() for k in v} | {k for v in a.served_peers.values() for k in v}),
        "first_seen": ts(a.first_seen),
        "last_seen": ts(a.last_seen),
        "packets": a.packets_sent + a.packets_recv,
        "bytes": a.bytes_sent + a.bytes_recv,
        "notes": a.mac_note or "",
    }


def inventory_to_dict(inv: Inventory) -> dict:
    zone_names = {z.id: z.name for z in inv.zones}
    assets = inv.asset_list()
    by_key = {a.key: a for a in assets}

    def ref(key: str) -> str:
        a = by_key[key]
        return f"{a.id} {a.label}" if a.label != a.ip else f"{a.id} {a.ip}"

    s = inv.stats
    sev = {k: 0 for k in ("high", "medium", "low", "info")}
    for f in inv.findings:
        sev[f.severity] += 1
    roles: dict[str, int] = {}
    for a in assets:
        roles[a.role] = roles.get(a.role, 0) + 1
    return {
        "tool": {"name": "pcap2inventory", "version": __version__},
        "disclaimer": DISCLAIMER,
        "capture": {
            "files": s.files,
            "frames": s.frames,
            "decoded": s.decoded,
            "recognised": s.classified,
            "start": ts(s.first_ts),
            "end": ts(s.last_ts),
            "duration_seconds": round(s.duration, 1),
            "protocols": dict(s.protocols.most_common()),
        },
        "summary": {
            "assets": len(assets),
            "controllers": sum(1 for a in assets if a.role.startswith("Controller") or a.role.startswith("Field")),
            "zones": len(inv.zones),
            "conduits": len(inv.conduits),
            "findings": sev,
            "roles": dict(sorted(roles.items(), key=lambda kv: -kv[1])),
        },
        "assets": [asset_row(a, zone_names) for a in assets],
        "zones": [
            {
                "id": z.id, "name": z.name, "level": z.level if z.level >= 0 else "", "purpose": z.purpose,
                "subnets": ", ".join(z.subnets), "asset_count": len(z.assets),
                "assets": ", ".join(ref(k) for k in z.assets),
                "target_sl": "", "notes": "",
            }
            for z in inv.zones
        ],
        "conduits": [
            {
                "id": c.id,
                "zone_a": f"{c.zone_a} {zone_names[c.zone_a]}",
                "zone_b": f"{c.zone_b} {zone_names[c.zone_b]}",
                "direction": ", ".join(sorted(c.directions)),
                "protocols": ", ".join(p for p, _ in c.protocols.most_common()),
                "conversations": c.conversations,
                "packets": c.packets,
                "operations": ", ".join(f"{op} {n}" for op, n in c.ops.most_common()),
                "cleartext_admin": ", ".join(sorted(c.cleartext)),
                "remote_access": ", ".join(sorted(c.remote_access)),
                "endpoints": "; ".join(f"{ref(cl)} -> {ref(sv)}" for cl, sv in sorted(c.pairs)),
            }
            for c in inv.conduits
        ],
        "findings": [
            {
                "id": f.id, "severity": f.severity, "title": f.title, "summary": f.summary, "why": f.why,
                "recommendation": f.recommendation,
                "iec62443": [f"{sr} {SR_TITLES.get(sr, '')}".strip() for sr in f.sr],
                "otcc": [f"{c} {OTCC_TITLES.get(c, '')}".strip() for c in f.otcc],
                "attack_ics": [f"{t} {ATTACK_TITLES.get(t, '')}".strip() for t in f.attack],
                "evidence": f.evidence,
                "assets": [ref(k) for k in f.assets if k in by_key],
            }
            for f in inv.findings
        ],
        "conversations": [
            {
                "client": ref(c.client), "server": ref(c.server), "client_key": c.client, "server_key": c.server,
                "protocol": c.protocol,
                "category": c.category, "transport": c.transport or "", "port": c.port or "",
                "packets": c.packets, "bytes": c.bytes,
                "operations": ", ".join(f"{op} {n}" for op, n in c.ops.most_common()),
                "details": ", ".join(f"{d} x{n}" for (_op, d), n in c.details.most_common(8)),
                "recognised_by": c.method,
                "first_seen": ts(c.first_seen), "last_seen": ts(c.last_seen),
            }
            for c in sorted(inv.conversations, key=lambda c: (-c.packets, c.protocol))
        ],
        "protocol_help": {p: PROTOCOLS[p].description for p in s.protocols if p in PROTOCOLS},
        "changes": None,
    }
