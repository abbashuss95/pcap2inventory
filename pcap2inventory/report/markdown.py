"""Markdown summary with a Mermaid diagram. GitHub renders it directly, no install needed."""

from __future__ import annotations

from pathlib import Path

from .diagram import ROLE_SHORT


def _q(s: str) -> str:
    return str(s).replace('"', "'").replace("|", "/")


ZONE_CLASS = {5: "ext", 4: "it", 3: "ops", 2: "sup", 1: "ctl", 0: "ctl"}


def mermaid(data: dict, max_names: int = 6) -> str:
    """Zones as boxes (with their members) and conduits as arrows. Red arrows deserve a look."""
    out = ["flowchart TB"]
    members: dict[str, list[dict]] = {z["id"]: [] for z in data["zones"]}
    for a in data["assets"]:
        zid = a["suggested_zone"].split(" ", 1)[0] if a["suggested_zone"] else None
        if zid in members:
            members[zid].append(a)
    levels = {}
    for z in sorted(data["zones"], key=lambda z: -(z["level"] if isinstance(z["level"], int) else -1)):
        lv = z["level"] if isinstance(z["level"], int) else -1
        levels[z["id"]] = lv
        title = f"<b>{_q(z['id'] + ' ' + z['name'])}</b>" + (f" · L{lv}" if 0 <= lv < 5 else "")
        ms = members[z["id"]]
        names = []
        for a in ms[:max_names]:
            short = ROLE_SHORT.get(a["suggested_role"], ("?", ""))[0]
            names.append(f"{_q(a['name'] or a['ip'] or a['mac'])} ({_q(short)})")
        if len(ms) > max_names:
            names.append(f"+{len(ms) - max_names} more")
        out.append(f'  {z["id"]}["{title}<br/>{"<br/>".join(names)}"]')
        out.append(f"  class {z['id']} {ZONE_CLASS.get(lv, 'una')}")
    red = []
    for i, c in enumerate(data["conduits"]):
        za, zb = c["zone_a"].split(" ", 1)[0], c["zone_b"].split(" ", 1)[0]
        protos = sorted({p.split(" ")[0] for p in c["protocols"].split(", ") if p})
        label = _q(f"{c['id']}: {', '.join(protos[:4])}{'…' if len(protos) > 4 else ''}")
        dirs = c["direction"].split(", ")
        if len(dirs) == 1 and dirs[0].startswith(zb):
            za, zb = zb, za
        arrow = "<-->" if len(dirs) > 1 else "-->"
        out.append(f'  {za} {arrow}|"{label}"| {zb}')
        la, lb = levels.get(za, -1), levels.get(zb, -1)
        if c["cleartext_admin"] or c["remote_access"] or 5 in (la, lb) or (
                la >= 0 and lb >= 0 and abs(la - lb) >= 2 and min(la, lb) <= 2):
            red.append(str(i))
    out += [
        "  classDef ext fill:#fdecea,stroke:#c62828,stroke-dasharray:5 4",
        "  classDef it fill:#eceff1,stroke:#607d8b",
        "  classDef ops fill:#e0f2f1,stroke:#00796b",
        "  classDef sup fill:#e3f2fd,stroke:#1565c0",
        "  classDef ctl fill:#e8f5e9,stroke:#2e7d32",
        "  classDef una fill:#fafafa,stroke:#9e9e9e",
    ]
    if red:
        out.append(f"  linkStyle {','.join(red)} stroke:#d32f2f,stroke-width:2.5px,color:#d32f2f")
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
        "Boxes are suggested zones with their devices; arrows are conduits (who starts the connection points the "
        "arrow). Red arrows skip levels, reach the internet, or carry remote access or clear-text admin.",
        "",
        "```mermaid",
        mermaid(data),
        "```",
        "",
        "## Findings",
        "",
        "| ID | Severity | Finding | IEC 62443-3-3 | NCA OTCC | ATT&CK for ICS |",
        "|---|---|---|---|---|---|",
    ]
    for f in data["findings"]:
        srs = ", ".join(x.split(" ", 2)[0] + " " + x.split(" ", 2)[1] for x in f["iec62443"])
        otcc = ", ".join(x.split(" ", 1)[0] for x in f["otcc"])
        attack = ", ".join(x.split(" ", 1)[0] for x in f["attack_ics"])
        lines.append(f"| {f['id']} | {f['severity']} | **{f['title']}**<br>{f['summary']} | {srs} | {otcc} | {attack} |")
    if data.get("changes"):
        ch = data["changes"]
        lines += ["", "## Changes since the baseline", "",
                  f"Compared with {', '.join(ch['baseline_files'])} ({ch['baseline_period']}): "
                  + (", ".join(f"{n} {k.lower()}" for k, n in ch["counts"].items()) or "no changes") + ".", "",
                  "| Change | Item | Before | Now |", "|---|---|---|---|"]
        for r in ch["rows"]:
            lines.append(f"| {r['change']} | {r['item']} | {r['before']} | {r['now']} |")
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
