"""Plain-language findings, each tied to IEC 62443-3-3 system requirements (SRs).

Findings describe what the capture shows. They are not proof of a vulnerability:
an engineer should confirm each one against how the site is meant to work.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .analyzer import Inventory

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

SR_TITLES = {
    "SR 1.1": "Human user identification and authentication",
    "SR 1.13": "Access via untrusted networks",
    "SR 2.1": "Authorization enforcement",
    "SR 2.8": "Auditable events",
    "SR 3.1": "Communication integrity",
    "SR 3.4": "Software and information integrity",
    "SR 4.1": "Information confidentiality",
    "SR 5.1": "Network segmentation",
    "SR 5.2": "Zone boundary protection",
    "SR 7.7": "Least functionality",
    "SR 7.8": "Control system component inventory",
}

TRUSTED_COMMANDERS = {"HMI / SCADA server", "Engineering workstation", "Controller (PLC / RTU / IED)",
                      "Building automation workstation"}
OT_LEVELS = {0, 1, 2, 3}


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    summary: str
    why: str
    recommendation: str
    sr: list[str]
    evidence: list[str] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)


def find_issues(inv: Inventory) -> None:
    A = inv.assets
    out: list[Finding] = []

    def label(key: str) -> str:
        a = A[key]
        return f"{a.label} ({a.ip})" if a.name and a.ip else a.label

    # 1. write / program / control commands from devices that should not send them
    ev, keys = [], set()
    for c in inv.conversations:
        risky = {op: n for op, n in c.ops.items() if op in ("write", "program", "control")}
        if not risky or c.category != "industrial" and c.protocol != "BACnet/IP":
            continue
        client = A[c.client]
        if client.role in TRUSTED_COMMANDERS:
            continue
        ops = ", ".join(f"{n} {op}" for op, n in sorted(risky.items()))
        ev.append(f"{label(c.client)} [{client.role}] -> {label(c.server)}: {c.protocol} {ops}")
        keys |= {c.client, c.server}
    if ev:
        out.append(Finding(
            "", "high", "Control commands from an unexpected device",
            "A device that does not look like an HMI or engineering workstation sent commands that change a controller.",
            "Industrial protocols such as Modbus have no login, so any computer that can reach a controller can change it. "
            "Commands from IT computers or unknown devices are a common sign of missing segmentation or misuse.",
            "Confirm who owns this device. If it should not command controllers, block it at the zone boundary and "
            "allow writes only from named HMIs and engineering workstations.",
            ["SR 2.1", "SR 5.2"], ev, sorted(keys)))

    # 2. conduits that skip levels or reach the internet
    zi = inv.zone_index
    for cd in inv.conduits:
        za, zb = zi[cd.zone_a], zi[cd.zone_b]
        if "external" in (za.template, zb.template):
            ot = za if zb.template == "external" else zb
            if ot.level in OT_LEVELS:
                out.append(Finding(
                    "", "high", f"OT zone talks to the internet ({ot.name})",
                    f"Devices in {ot.name} exchanged traffic with public internet addresses over conduit {cd.id}.",
                    "Direct internet paths from OT bypass the DMZ and are a common way in for attackers and malware.",
                    "Find out why these devices reach the internet. Route needed updates or vendor access through a "
                    "DMZ or a managed remote-access service, and block direct internet access.",
                    ["SR 5.1", "SR 5.2", "SR 1.13"],
                    [f"{label(c)} <-> {label(s)}" for c, s in sorted(cd.pairs)] +
                    [f"Protocols: {', '.join(sorted(cd.protocols))}"],
                    sorted({k for pair in cd.pairs for k in pair})))
            continue
        if za.level < 0 or zb.level < 0:
            continue
        gap = abs(za.level - zb.level)
        low, high = sorted((za, zb), key=lambda z: z.level)
        if gap >= 2 and low.level <= 2:
            sev = "high" if high.level >= 4 else "medium"
            out.append(Finding(
                "", sev, f"{high.name} reaches {low.name} directly",
                f"Conduit {cd.id} connects level {high.level} to level {low.level} without passing through the levels in "
                "between.",
                "The Purdue model and IEC 62443 expect traffic to step through each level (often through a DMZ). "
                "Skipping levels means a compromise in the higher zone can reach controllers directly.",
                "Check whether this path is needed. If it is, route it through a DMZ or a jump host and restrict it to "
                "the listed protocols at the boundary firewall.",
                ["SR 5.1", "SR 5.2"],
                [f"{label(c)} -> {label(s)}" for c, s in sorted(cd.pairs)] +
                [f"Protocols: {', '.join(sorted(cd.protocols))}"],
                sorted({k for pair in cd.pairs for k in pair})))

    # 3. remote access into OT
    ev, keys = [], set()
    for c in inv.conversations:
        if c.category != "remote_access":
            continue
        cl, sv = A[c.client], A[c.server]
        if sv.level in OT_LEVELS and (cl.level is None or cl.level >= 4 or cl.is_external):
            ev.append(f"{label(c.client)} [{cl.role}] -> {label(c.server)} [{sv.role}]: {c.protocol}")
            keys |= {c.client, c.server}
    if ev:
        out.append(Finding(
            "", "high", "Remote access into OT from IT or the internet",
            "Interactive remote access (such as RDP, VNC or SSH) reaches OT devices from outside the OT zones.",
            "Remote access is one of the most common ways attackers reach control systems.",
            "Send remote access through a jump host in a DMZ with multi-factor authentication, and log every session.",
            ["SR 1.13", "SR 5.2", "SR 1.1"], ev, sorted(keys)))

    # 4. clear-text management services on OT devices
    ev, keys = [], set()
    for c in inv.conversations:
        if not c.cleartext or c.category not in ("remote_access", "file_transfer", "web", "management"):
            continue
        sv = A[c.server]
        if sv.level in OT_LEVELS:
            ev.append(f"{label(c.server)} [{sv.role}] serves {c.protocol} ({c.transport}/{c.port}), used by {label(c.client)}")
            keys |= {c.client, c.server}
    if ev:
        out.append(Finding(
            "", "medium", "Unencrypted management services on OT devices",
            "OT devices accept logins or file transfers over protocols that send passwords and data in clear text.",
            "Anyone who can capture traffic on this network can read passwords sent over Telnet, FTP, HTTP or SNMP v1/v2c.",
            "Turn off services that are not needed. Where they are needed, use encrypted versions (SSH, HTTPS, SFTP, SNMPv3).",
            ["SR 4.1", "SR 1.1", "SR 7.7"], ev, sorted(keys)))

    # 5. program downloads, stops and restarts
    ev, keys = [], set()
    for c in inv.conversations:
        details = [d for (op, d), _ in c.details.most_common() if op in ("program", "control")]
        risky = {op: n for op, n in c.ops.items() if op in ("program", "control")}
        if not risky:
            continue
        ops = ", ".join(f"{n} {op}" for op, n in sorted(risky.items()))
        shown = "; ".join(details[:4])
        ev.append(f"{label(c.client)} -> {label(c.server)}: {c.protocol} {ops} ({shown})")
        keys |= {c.client, c.server}
    if ev:
        out.append(Finding(
            "", "info", "Logic changes, stops or restarts were seen",
            "Someone downloaded or uploaded control logic, or stopped or restarted a controller, during the capture.",
            "These are normal engineering actions, but they are also what an attacker does to change a process.",
            "Match each event to an approved change or work order. Keep controllers in RUN or protected mode when "
            "nobody is working on them.",
            ["SR 3.4", "SR 2.8"], ev, sorted(keys)))

    # 6. OPC UA without security
    ev = [f"{label(a.key)}: secure channel opened with security policy None"
          for a in inv.asset_list() if a.identity.get("opcua_security_none")]
    if ev:
        out.append(Finding(
            "", "medium", "OPC UA used without security",
            "OPC UA sessions were opened with the security policy 'None', so messages are neither signed nor encrypted.",
            "OPC UA supports signing and encryption, but with policy None anyone on the path can read or change data.",
            "Configure the server to require Sign or SignAndEncrypt and disable the None endpoint.",
            ["SR 3.1", "SR 4.1"], ev, [a.key for a in inv.asset_list() if a.identity.get("opcua_security_none")]))

    # 7. zones that share a subnet (flat network)
    by_subnet: dict[str, set[str]] = defaultdict(set)
    for z in inv.zones:
        if z.template in ("external", "unassigned"):
            continue
        for key in z.assets:
            sn = A[key].subnet
            if sn:
                by_subnet[sn].add(z.id)
    for sn, zids in sorted(by_subnet.items()):
        if len(zids) < 2:
            continue
        zs = sorted((zi[z] for z in zids), key=lambda z: (z.level, int(z.id[1:])))
        sev = "high" if zs[-1].level >= 4 and zs[0].level <= 2 else "medium"
        members = [label(k) for z in zs for k in z.assets if A[k].subnet == sn]
        out.append(Finding(
            "", sev, f"Different zones share one subnet ({sn})",
            f"Devices suggested for {', '.join(z.name for z in zs)} are in the same subnet, so nothing filters traffic "
            "between them.",
            "Zones only protect anything when traffic between them passes a boundary device such as a firewall.",
            "Move these functions into separate VLANs/subnets with a firewall or ACL between them, or confirm the "
            "suggested roles are wrong.",
            ["SR 5.1"], members, sorted(k for z in zs for k in z.assets if A[k].subnet == sn)))

    # 8. devices to verify on site
    ev, keys = [], []
    for a in inv.asset_list():
        reasons = []
        if a.role == "Unknown":
            reasons.append("role unknown")
        elif a.confidence == "low" and a.role not in ("IT host", "External / internet host"):
            reasons.append("low confidence")
        if a.mac_note and not a.is_external:
            reasons.append("MAC not visible (behind a router)")
        if reasons:
            ev.append(f"{label(a.key)}: {', '.join(reasons)}")
            keys.append(a.key)
    if ev:
        out.append(Finding(
            "", "info", "Devices to verify on site",
            "Passive analysis could not identify these devices with confidence.",
            "An inventory is only useful if it is complete and correct. Devices that were quiet during the capture "
            "are missed entirely.",
            "Check these devices physically or in switch tables, and capture for longer (a full shift, including "
            "start-up and maintenance) to see more.",
            ["SR 7.8"], ev, keys))

    out.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    for i, f in enumerate(out, 1):
        f.id = f"F{i}"
    inv.findings = out
