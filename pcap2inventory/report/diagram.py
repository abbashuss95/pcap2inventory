"""Draw the zones-and-conduits model as a self-contained SVG (no JavaScript, works offline)."""

from __future__ import annotations

from html import escape

ROLE_SHORT = {
    "Field device / remote I/O": ("I/O", "#2e7d32"),
    "Controller (PLC / RTU / IED)": ("Controller", "#1b5e20"),
    "Building automation controller": ("BAS controller", "#6d4c41"),
    "Building automation workstation": ("BAS workstation", "#8d6e63"),
    "HMI / SCADA server": ("HMI / SCADA", "#1565c0"),
    "Engineering workstation": ("Engineering WS", "#6a1b9a"),
    "OPC UA / data server": ("OPC UA server", "#00838f"),
    "Historian / database server": ("Historian", "#00838f"),
    "Infrastructure server (DNS / NTP / directory)": ("Infra server", "#00695c"),
    "IT host": ("IT host", "#546e7a"),
    "Unrecognised industrial client": ("Unrecognised client", "#c62828"),
    "Network device": ("Network", "#455a64"),
    "External / internet host": ("Internet", "#b71c1c"),
    "Unknown": ("Unknown", "#9e9e9e"),
}
ZONE_FILL = {5: "#fdecea", 4: "#eceff1", 3: "#e0f2f1", 2: "#e3f2fd", 1: "#e8f5e9", 0: "#e8f5e9", -1: "#fafafa"}

W = 1120
CORRIDOR = 170
CHIP_W, CHIP_H, PAD = 172, 58, 12


def _zone_level(z: dict) -> int:
    return z["level"] if isinstance(z["level"], int) else -1


def render_svg(data: dict) -> str:
    zones = data["zones"]
    if not zones:
        return '<svg xmlns="http://www.w3.org/2000/svg" width="400" height="60"><text x="10" y="35">No zones</text></svg>'
    members: dict[str, list[dict]] = {z["id"]: [] for z in zones}
    for a in data["assets"]:
        zid = a["suggested_zone"].split(" ", 1)[0] if a["suggested_zone"] else None
        if zid in members:
            members[zid].append(a)

    rows: dict[int, list[dict]] = {}
    for z in zones:
        rows.setdefault(_zone_level(z), []).append(z)
    order = sorted(rows, key=lambda lv: -lv if lv >= 0 else 99)

    usable = W - CORRIDOR - 20
    boxes: dict[str, tuple[float, float, float, float]] = {}
    row_of: dict[str, int] = {}
    parts: list[str] = []
    y = 20.0
    for ri, lv in enumerate(order):
        zs = rows[lv]
        gap = 24
        zw = (usable - gap * (len(zs) - 1)) / len(zs)
        cols = max(1, int((zw - PAD) // (CHIP_W + PAD)))
        heights = []
        for z in zs:
            n = max(1, len(members[z["id"]]))
            heights.append(44 + ((n + cols - 1) // cols) * (CHIP_H + PAD))
        h = max(heights)
        x = 20.0
        for z in zs:
            boxes[z["id"]] = (x, y, zw, h)
            row_of[z["id"]] = ri
            fill = ZONE_FILL.get(_zone_level(z), "#fafafa")
            title = f"{z['id']} {z['name']}"
            sub = f"Level {z['level']}" if z["level"] != "" and z["level"] != 5 else ""
            if z["subnets"]:
                sub = f"{sub} · {z['subnets']}" if sub else z["subnets"]
            dash = ' stroke-dasharray="6 4"' if _zone_level(z) == 5 else ""
            parts.append(f'<rect x="{x:.0f}" y="{y:.0f}" width="{zw:.0f}" height="{h:.0f}" rx="10" fill="{fill}" '
                         f'stroke="#90a4ae"{dash}/>')
            parts.append(f'<text x="{x + 12:.0f}" y="{y + 22:.0f}" class="p2i-zt">{escape(title)}</text>')
            if sub:
                parts.append(f'<text x="{x + zw - 12:.0f}" y="{y + 22:.0f}" class="p2i-zs" text-anchor="end">'
                             f'{escape(sub)}</text>')
            for i, a in enumerate(members[z["id"]]):
                cx = x + PAD + (i % cols) * (CHIP_W + PAD)
                cy = y + 36 + (i // cols) * (CHIP_H + PAD)
                short, color = ROLE_SHORT.get(a["suggested_role"], ("?", "#9e9e9e"))
                label = a["name"] or a["ip"] or a["mac"]
                if len(label) > 24:
                    label = label[:23] + "…"
                tip = f"{a['id']} {a['name'] or ''} {a['ip']} · {a['suggested_role']} ({a['confidence']})"
                parts.append(f'<g><title>{escape(tip)}</title>'
                             f'<rect x="{cx:.0f}" y="{cy:.0f}" width="{CHIP_W}" height="{CHIP_H}" rx="6" fill="#fff" '
                             f'stroke="{color}" stroke-width="1.5"/>'
                             f'<rect x="{cx:.0f}" y="{cy:.0f}" width="5" height="{CHIP_H}" rx="2" fill="{color}"/>'
                             f'<text x="{cx + 12:.0f}" y="{cy + 17:.0f}" class="p2i-an">{escape(label)}</text>'
                             f'<text x="{cx + 12:.0f}" y="{cy + 33:.0f}" class="p2i-ar" fill="{color}">{escape(short)}</text>'
                             f'<text x="{cx + 12:.0f}" y="{cy + 49:.0f}" class="p2i-ai">'
                             f'{escape(a["ip"] if a["ip"] and a["name"] else (a["mac"] if a["name"] else ""))}</text></g>')
            x += zw + gap
        y += h + 70

    height = y - 40
    lines: list[str] = []
    corridor_n = 0
    pair_count: dict[tuple, int] = {}
    for c in data["conduits"]:
        za, zb = c["zone_a"].split(" ", 1)[0], c["zone_b"].split(" ", 1)[0]
        if za not in boxes or zb not in boxes:
            continue
        flagged = bool(c["cleartext_admin"] or c["remote_access"])
        la = next(_zone_level(z) for z in zones if z["id"] == za)
        lb = next(_zone_level(z) for z in zones if z["id"] == zb)
        if 5 in (la, lb) or (la >= 0 and lb >= 0 and abs(la - lb) >= 2 and min(la, lb) <= 2):
            flagged = True
        color = "#d32f2f" if flagged else "#607d8b"
        marker = "arr-r" if flagged else "arr"
        (ax, ay, aw, ah), (bx, by, bw, bh) = boxes[za], boxes[zb]
        upper, lower = za, zb
        if row_of[za] > row_of[zb]:
            (ax, ay, aw, ah), (bx, by, bw, bh) = (bx, by, bw, bh), (ax, ay, aw, ah)
            upper, lower = zb, za
        dirs = set(c["direction"].split(", "))
        # arrowheads point at the zone that answers (the server side)
        heads = ""
        if f"{upper} -> {lower}" in dirs:
            heads += f' marker-end="url(#{marker})"'
        if f"{lower} -> {upper}" in dirs:
            heads += f' marker-start="url(#{marker})"'
        k = pair_count.get((za, zb), 0)
        pair_count[(za, zb)] = k + 1
        protos = sorted({p.split(" ")[0] for p in c["protocols"].split(", ") if p})
        label = f"{c['id']}: {', '.join(protos[:3])}{'…' if len(protos) > 3 else ''}"
        rdiff = abs(row_of[za] - row_of[zb])
        if rdiff == 0:
            x1, x2 = ax + aw / 2, bx + bw / 2
            top = ay - 28
            path = f"M{x1:.0f},{ay:.0f} C{x1:.0f},{top:.0f} {x2:.0f},{top:.0f} {x2:.0f},{by:.0f}"
            lx, ly = (x1 + x2) / 2, top + 6
        elif rdiff == 1:
            x1 = ax + aw / 2 + (k * 14)
            x2 = bx + bw / 2 + (k * 14)
            y1, y2 = ay + ah, by
            mid = (y1 + y2) / 2
            path = f"M{x1:.0f},{y1:.0f} C{x1:.0f},{mid:.0f} {x2:.0f},{mid:.0f} {x2:.0f},{y2:.0f}"
            lx, ly = (x1 + x2) / 2, mid
        else:
            # route around the right-hand side, then drop into the target zone from above
            cx = W - CORRIDOR + 30 + corridor_n * 26
            corridor_n += 1
            y1 = ay + 30 + corridor_n * 8
            yt = by - 22 - corridor_n * 6
            tx = bx + bw * 0.75 + corridor_n * 10
            path = (f"M{ax + aw:.0f},{y1:.0f} L{cx:.0f},{y1:.0f} L{cx:.0f},{yt:.0f} L{tx:.0f},{yt:.0f} "
                    f"L{tx:.0f},{by:.0f}")
            lx, ly = cx, (y1 + yt) / 2 + corridor_n * 14
        lines.append(f'<path d="{path}" fill="none" stroke="{color}" stroke-width="2.2"{heads} '
                     f'opacity="0.85"><title>{escape(c["id"] + ": " + c["protocols"])}</title></path>')
        tw = 7 * len(label) + 14
        lines.append(f'<g><rect x="{lx - tw / 2:.0f}" y="{ly - 11:.0f}" width="{tw:.0f}" height="20" rx="10" '
                     f'fill="#fff" stroke="{color}"/><text x="{lx:.0f}" y="{ly + 4:.0f}" class="p2i-cl" text-anchor="middle" '
                     f'fill="{color}">{escape(label)}</text></g>')

    style = ("<style>.p2i-zt{font:600 14px system-ui,sans-serif;fill:#263238}.p2i-zs{font:12px system-ui,sans-serif;"
             "fill:#546e7a}.p2i-an{font:600 12px system-ui,sans-serif;fill:#212121}.p2i-ar{font:11px system-ui,sans-serif}"
             ".p2i-cl{font:600 11px system-ui,sans-serif}.p2i-ai{font:11px ui-monospace,monospace;fill:#546e7a}</style>")
    defs = ('<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#607d8b"/></marker>'
            '<marker id="arr-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#d32f2f"/></marker></defs>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height:.0f}" width="100%" role="img" '
            f'aria-label="Suggested zones and conduits">{style}{defs}{"".join(parts)}{"".join(lines)}</svg>')
