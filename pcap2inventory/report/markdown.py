"""Markdown summary with a Mermaid diagram. GitHub renders it directly, no install needed."""

from __future__ import annotations

from pathlib import Path

from .diagram import ROLE_SHORT


def _q(s: str) -> str:
    return str(s).replace('"', "'").replace("|", "/")


def mermaid(data: dict, max_per_zone: int = 12) -> str:
    out = ["flowchart TB"]
    members: dict[str, list[dict]] = {z["id"]: [] for z in data["zones"]}
    for a in data["assets"]:
        zid = a["suggested_zone"].split(" ", 1)[0] if a["suggested_zone"] else None
        if zid in members:
            members[zid].append(a)
    for z in sorted(data["zones"], key=lambda z: -(z["level"] if isinstance(z["level"], int) else -1)):
        lvl = f" · L{z['level']}" if isinstance(z["level"], int) and z["level"] < 5 else ""
        out.append(f'  subgraph {z["id"]}["{_q(z["id"] + " " + z["name"] + lvl)}"]')
        ms = members[z["id"]]
        for a in ms[:max_per_zone]:
            short = ROLE_SHORT.get(a["suggested_role"], ("?", ""))[0]
            label = a["name"] or a["ip"] or a["mac"]
            ip = f"<br/>{a['ip']}" if a["ip"] and a["name"] else ""
            out.append(f'    {a["id"]}["{_q(label)}<br/>{_q(short)}{ip}"]')
        if len(ms) > max_per_zone:
            out.append(f'    {z["id"]}_more["+{len(ms) - max_per_zone} more"]')
        out.append("  end")
    for c in data["conduits"]:
        za, zb = c["zone_a"].split(" ", 1)[0], c["zone_b"].split(" ", 1)[0]
        protos = sorted({p.split(" ")[0] for p in c["protocols"].split(", ") if p})
        label = _q(f"{c['id']}: {', '.join(protos[:4])}")
        dirs = c["direction"].split(", ")
        if len(dirs) == 1 and dirs[0].startswith(zb):
            za, zb = zb, za
        arrow = "<-->" if len(dirs) > 1 else "-->"
        out.append(f'  {za} {arrow}|"{label}"| {zb}')
    return "\n".join(out)


def write_markdown(data: dict, path: Path) -> Path:
    cap, s = data["capture"], data["summary"]
    lines = [
        "# pcap2inventory report",
        "",
        f"> {data['disclaimer']}",
        "",
        f"**Capture:** {', '.join(cap['files'])} · {cap['start']} to {cap['end']} · {cap['frames']} packets",
        "",
        f"**Found:** {s['assets']} devices · {s['controllers']} controllers and field devices · "
        f"{s['zones']} suggested zones · {s['conduits']} conduits · "
        + ", ".join(f"{v} {k}" for k, v in s["findings"].items() if v) + " findings",
        "",
        "## Suggested zones and conduits",
        "",
        "```mermaid",
        mermaid(data),
        "```",
        "",
        "## Findings",
        "",
        "| ID | Severity | Finding | IEC 62443-3-3 |",
        "|---|---|---|---|",
    ]
    for f in data["findings"]:
        srs = ", ".join(x.split(" ", 2)[0] + " " + x.split(" ", 2)[1] for x in f["iec62443"])
        lines.append(f"| {f['id']} | {f['severity']} | **{f['title']}**<br>{f['summary']} | {srs} |")
    lines += ["", "## Assets", "", "| ID | Name | IP | Vendor (MAC) | Suggested role | Confidence | Zone |",
              "|---|---|---|---|---|---|---|"]
    for a in data["assets"]:
        lines.append(f"| {a['id']} | {a['name']} | {a['ip']} | {a['mac_vendor']} | {a['suggested_role']} | "
                     f"{a['confidence']} | {a['suggested_zone']} |")
    lines += ["", "## Conduits", "", "| Conduit | Between | Who starts | Protocols |", "|---|---|---|---|"]
    for c in data["conduits"]:
        lines.append(f"| {c['id']} | {c['zone_a']} ↔ {c['zone_b']} | {c['direction']} | {c['protocols']} |")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
