"""Suggest what each device is, from how it behaves on the network.

Every role is a *suggestion* with a confidence and the evidence behind it.
Passive analysis only sees traffic that happened during the capture, so a role
must always be confirmed by someone who knows the site.
"""

from __future__ import annotations

from .analyzer import Asset, Inventory
from .protocols.registry import PROTOCOLS

CONTROLLER_PROTOCOLS = {
    "Modbus/TCP", "S7comm", "S7comm-plus", "ISO-TSAP", "DNP3", "EtherNet/IP", "IEC 60870-5-104",
    "Omron FINS", "MELSEC/SLMP", "GE SRTP", "CODESYS", "PCWorx", "ProConOS", "HART-IP",
}
ENGINEERING_ONLY = {"CODESYS", "PCWorx", "ProConOS", "S7comm-plus"}
L2_FIELD = {"PROFINET", "IEC 61850 GOOSE", "IEC 61850 SV", "EtherCAT"}
INFRA_SERVICES = {"DNS", "NTP", "LDAP", "Kerberos", "DHCP"}
DATABASES = {"MS-SQL", "MySQL", "PostgreSQL", "Oracle"}
NETWORK_VENDORS = ("cisco", "hirschmann", "moxa", "juniper", "aruba", "fortinet", "palo alto", "ruggedcom",
                   "westermo", "belden", "extreme networks", "netgear", "mikrotik", "phoenix contact", "siemens")

# role -> Purdue-style level (None: not placed in a level)
ROLE_LEVELS = {
    "Field device / remote I/O": 0,
    "Controller (PLC / RTU / IED)": 1,
    "Building automation controller": 1,
    "HMI / SCADA server": 2,
    "Engineering workstation": 2,
    "Building automation workstation": 2,
    "OPC UA / data server": 3,
    "Historian / database server": 3,
    "Infrastructure server (DNS / NTP / directory)": 3,
    "IT host": 4,
    "Unrecognised industrial client": None,
    "Router / gateway": None,
    "Network device": None,
    "External / internet host": None,
    "Unknown": None,
}

ROLE_HELP = {
    "Field device / remote I/O": "Remote I/O, drive or instrument that a controller talks to.",
    "Controller (PLC / RTU / IED)": "Runs the physical process: answers industrial-protocol requests from HMIs and engineering stations.",
    "Building automation controller": "HVAC, lighting or access controller speaking BACnet.",
    "HMI / SCADA server": "Operator screens or SCADA servers: poll controllers for values and send setpoints.",
    "Engineering workstation": "Computer used to program controllers: downloads logic, changes modes.",
    "Building automation workstation": "Building management workstation polling BACnet controllers.",
    "OPC UA / data server": "Serves process data to other systems over OPC UA.",
    "Historian / database server": "Collects and stores process data, often shared with business systems.",
    "Infrastructure server (DNS / NTP / directory)": "Provides names, time or logins to other machines.",
    "Unrecognised industrial client": "Sends industrial-protocol commands but does not poll like an HMI. Find out who uses it.",
    "IT host": "Uses only general IT protocols (web, file sharing, remote desktop) in this capture.",
    "Router / gateway": "Forwards traffic between subnets. Sits on a zone boundary.",
    "Network device": "Switch, firewall or other network equipment.",
    "External / internet host": "Public internet address: not part of the site.",
    "Unknown": "Not enough traffic to tell. Check this device on site.",
}


def _payload_verified(inv: Inventory, a: Asset, protocols: set[str]) -> bool:
    return any(
        c.method == "payload" and c.protocol in protocols and a.key in (c.client, c.server)
        for c in inv.conversations
    )


UNUSUAL_VENDORS = ("raspberry pi", "espressif", "arduino", "locally administered or randomised")


def _unusual_hardware(a: Asset) -> None:
    """Hobby boards and randomised MACs are rare in plant equipment: lower confidence and say why."""
    vendor = (a.vendor or "").lower()
    if any(v in vendor for v in UNUSUAL_VENDORS) and a.role not in ("External / internet host", "Router / gateway"):
        a.confidence = "low"
        a.evidence.append(f"MAC vendor is '{a.vendor}', which is unusual for plant equipment: check who installed it")


def assign_roles(inv: Inventory) -> None:
    assets = inv.assets
    # pass 1: controllers are recognised from what they serve
    controllers: set[str] = set()
    for a in assets.values():
        if a.is_router or a.is_external:
            continue
        if set(a.served) & CONTROLLER_PROTOCOLS or a.l2_protocols & L2_FIELD and not a.ip:
            controllers.add(a.key)

    for a in assets.values():
        _assign(inv, a, controllers)
        _unusual_hardware(a)
        if len(a.unanswered) >= 3:
            a.evidence.append(f"Tried {len(a.unanswered)} services that never answered (closed ports or silent hosts)")


def _set(a: Asset, role: str, confidence: str, evidence: list[str]) -> None:
    a.role, a.confidence, a.evidence = role, confidence, evidence
    a.level = ROLE_LEVELS.get(role)


def _assign(inv: Inventory, a: Asset, controllers: set[str]) -> None:
    served = set(a.served)
    used = set(a.client_peers)
    ops_out = {op for (_p, op) in a.ops_out}
    ics_used = used & CONTROLLER_PROTOCOLS
    ident = a.identity
    vendor = (a.vendor or "").lower()

    if a.is_router:
        n = len(a.router_ips)
        _set(a, "Router / gateway", "medium",
             [f"Its MAC address carries traffic for {n} other IP address{'es' if n != 1 else ''} in different subnets"])
        return
    if a.is_external:
        _set(a, "External / internet host", "high", ["Public (internet-routable) IP address"])
        return

    # ---- controllers and field devices
    if a.key in controllers:
        ev = []
        ctrl_served = sorted(served & CONTROLLER_PROTOCOLS)
        if ctrl_served:
            ports = ", ".join(sorted({p for proto in ctrl_served for p in a.served[proto]}))
            ev.append(f"Answers {', '.join(ctrl_served)} requests ({ports})")
        if a.l2_protocols & L2_FIELD:
            ev.append(f"Sends {', '.join(sorted(a.l2_protocols & L2_FIELD))} frames")
        dtype = ident.get("device_type", "")
        if ident.get("product"):
            ev.append(f"Identifies itself as '{ident['product']}' ({ident.get('source', 'device identity')})")
        if ident.get("vendor") and ident.get("source", "").startswith("Modbus"):
            ev.append(f"Modbus device identification: vendor '{ident['vendor']}'")
        clients = {c for proto in ctrl_served for c in a.served_peers.get(proto, set())}
        field = bool(clients) and clients <= controllers and not ics_used
        if not a.ip and a.l2_protocols & {"PROFINET", "EtherCAT"}:
            field = True
            ev.append("Layer-2 only device with no IP traffic, typical of an I/O device under a PLC")
        if dtype in ("AC drive", "General purpose discrete I/O", "Communications adapter"):
            field = True
            ev.append(f"Device type reported as '{dtype}'")
        elif dtype == "Programmable logic controller":
            field = False
            ev.append("Device type reported as 'Programmable logic controller'")
        if field and clients:
            ev.append("Only polled by other controllers, so likely I/O under a PLC")
        if "DNP3" in served:
            ev.append("DNP3 outstation (RTU or IED)")
        if "IEC 60870-5-104" in served:
            ev.append("IEC 104 controlled station (RTU or substation gateway)")
        verified = _payload_verified(inv, a, served & CONTROLLER_PROTOCOLS) or bool(a.l2_protocols & L2_FIELD)
        conf = "high" if verified and (ident or len(clients) >= 2 or dtype) else ("medium" if verified else "low")
        if not verified:
            ev.append("Recognised by port number only")
        _set(a, "Field device / remote I/O" if field else "Controller (PLC / RTU / IED)", conf, ev)
        return

    # ---- building automation
    if "BACnet/IP" in served and "BACnet/IP" not in used:
        ev = ["Announces itself or answers as a BACnet device"]
        if ident.get("bacnet_device_instance") is not None:
            ev.append(f"BACnet device instance {ident['bacnet_device_instance']}, {ident.get('vendor', '')}".rstrip(", "))
        _set(a, "Building automation controller", "high" if ident else "medium", ev)
        return
    if "BACnet/IP" in used and not ics_used:
        _set(a, "Building automation workstation", "medium", ["Sends BACnet requests (reads, writes or Who-Is) to building controllers"])
        return

    # ---- engineering vs HMI
    if ics_used:
        targets = {k for proto in ics_used for k in a.client_peers.get(proto, set())}
        prog = sorted({f"{p}: {op}" for (p, op) in a.ops_out if op in ("program", "control") and p in ics_used})
        eng_proto = ics_used & ENGINEERING_ONLY
        if prog or eng_proto:
            ev = []
            if prog:
                ev.append("Sent " + ", ".join(prog) + " commands")
            if eng_proto:
                ev.append(f"Uses engineering protocol {', '.join(sorted(eng_proto))}")
            ev.append(f"Talks to {len(targets)} controller{'s' if len(targets) != 1 else ''}")
            if a.served.get("RDP") or a.served.get("VNC"):
                ev.append("Accepts remote desktop connections")
            _set(a, "Engineering workstation", "high" if prog else "medium", ev)
            return
        reads = sum(n for (p, op), n in a.ops_out.items() if p in ics_used and op == "read")
        if reads < 3 and "write" in ops_out:
            _set(a, "Unrecognised industrial client", "medium", [
                f"Sent write commands over {', '.join(sorted(ics_used))} to {len(targets)} device(s)",
                "Does not poll values the way an HMI or SCADA server does",
            ])
            return
        ev = [f"Polls {len(targets)} device{'s' if len(targets) != 1 else ''} over {', '.join(sorted(ics_used))}"]
        if "write" in ops_out:
            ev.append("Also sends write commands (setpoints or outputs)")
        if "OPC UA" in served:
            ev.append("Also serves OPC UA to other systems")
        conf = "high" if len(targets) >= 2 or "write" in ops_out else "medium"
        _set(a, "HMI / SCADA server", conf, ev)
        return

    # ---- level 3 servers
    if "OPC UA" in served:
        _set(a, "OPC UA / data server", "medium", ["Serves OPC UA to other systems"])
        return
    if "OPC UA" in used or served & DATABASES:
        ev = []
        if "OPC UA" in used:
            ev.append("Collects data over OPC UA")
        if served & DATABASES:
            ev.append(f"Serves {', '.join(sorted(served & DATABASES))}")
        _set(a, "Historian / database server", "medium", ev)
        return
    if served & INFRA_SERVICES:
        _set(a, "Infrastructure server (DNS / NTP / directory)", "medium",
             [f"Serves {', '.join(sorted(served & INFRA_SERVICES))}"])
        return

    # ---- network devices
    mgmt_only = served and served <= {"SNMP", "Telnet", "SSH", "HTTP", "HTTPS", "Syslog"} and not used - INFRA_SERVICES
    if "LLDP" in a.l2_protocols or (mgmt_only and any(v in vendor for v in NETWORK_VENDORS)):
        ev = []
        if "LLDP" in a.l2_protocols:
            ev.append("Sends LLDP announcements")
        if mgmt_only:
            ev.append(f"Only offers management services ({', '.join(sorted(served))})")
        if a.vendor:
            ev.append(f"MAC vendor: {a.vendor}")
        _set(a, "Network device", "medium" if "LLDP" in a.l2_protocols else "low", ev)
        return

    # ---- IT hosts
    it_used = {p for p in used if (i := PROTOCOLS.get(p)) and i.category not in ("industrial", "building")}
    if it_used - {"ARP", "DNS", "NTP", "DHCP"} or served - INFRA_SERVICES:
        protos = sorted((it_used | served) - {"ARP"})
        _set(a, "IT host", "low", [f"Only general IT protocols seen: {', '.join(protos)}"])
        return

    ev = ["Too little traffic in this capture to suggest a role"]
    if a.mac_note:
        ev.append(a.mac_note)
    _set(a, "Unknown", "low", ev)
