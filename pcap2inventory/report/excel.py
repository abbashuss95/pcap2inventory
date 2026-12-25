"""Excel workbook: a ready-to-use start for an asset register and a zones-and-conduits worksheet."""

from __future__ import annotations

from pathlib import Path

from ..glossary import GLOSSARY

HEADER_FILL = "1F3A5F"
SEV_FILLS = {"high": "F8D7DA", "medium": "FFF3CD", "low": "E2E3E5", "info": "D1ECF1"}
CONF_FILLS = {"high": "D4EDDA", "medium": "FFF3CD", "low": "F8D7DA"}

ASSET_COLUMNS = [
    ("id", "Asset ID", 9), ("name", "Name", 24), ("ip", "IP address", 15), ("mac", "MAC address", 18),
    ("mac_vendor", "MAC vendor (IEEE OUI)", 26), ("device_identity", "Device identity (from traffic)", 34),
    ("vlans", "VLAN", 7), ("suggested_role", "Suggested role", 28), ("confidence", "Confidence", 11),
    ("evidence", "Why this role", 55), ("suggested_zone", "Suggested zone", 22), ("level", "Purdue level", 8),
    ("protocols_served", "Protocols served", 34), ("protocols_used", "Protocols used as client", 30),
    ("talks_to", "Peers", 7), ("first_seen", "First seen", 21), ("last_seen", "Last seen", 21),
    ("packets", "Packets", 9), ("notes", "Notes from analysis", 30),
]
REGISTER_COLUMNS = [("Confirmed role", 22), ("Owner", 16), ("Location / cabinet", 18), ("Criticality", 12),
                    ("Firmware (verified)", 18), ("Reviewer notes", 30)]


def write_excel(data: dict, path: Path) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    bold_white = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor=HEADER_FILL)
    reg_fill = PatternFill("solid", fgColor="4A6B8A")
    wrap = Alignment(wrap_text=True, vertical="top")

    def table(ws, headers, rows, widths, extra=None):
        extra = extra or []
        for c, (h, w) in enumerate(list(zip(headers, widths, strict=True)) + extra, 1):
            cell = ws.cell(row=1, column=c, value=h)
            cell.font = bold_white
            cell.fill = reg_fill if c > len(headers) else head_fill
            cell.alignment = Alignment(wrap_text=True, vertical="center")
            ws.column_dimensions[get_column_letter(c)].width = w
        for r, row in enumerate(rows, 2):
            for c, v in enumerate(row, 1):
                cell = ws.cell(row=r, column=c, value=v)
                cell.alignment = wrap
        ws.freeze_panes = "B2"
        # print-ready: landscape, all columns on one page width, header row on every page
        ws.page_setup.orientation = "landscape"
        ws.page_setup.paperSize = ws.PAPERSIZE_A4
        ws.sheet_properties.pageSetUpPr.fitToPage = True
        ws.page_setup.fitToWidth = 1
        ws.page_setup.fitToHeight = 0
        ws.print_title_rows = "1:1"
        last_col = get_column_letter(len(headers) + len(extra))
        ws.auto_filter.ref = f"A1:{last_col}{max(1, len(rows) + 1)}"
        ws.row_dimensions[1].height = 32

    # Read me
    ws = wb.active
    ws.title = "Read me"
    cap = data["capture"]
    summary = data["summary"]
    lines = [
        ("pcap2inventory report", None),
        ("", None),
        ("What this is", "An asset list and a draft IEC 62443 zones-and-conduits model, built only by reading a capture file."),
        ("Important", data["disclaimer"]),
        ("", None),
        ("Capture file(s)", ", ".join(cap["files"])),
        ("Capture period", f"{cap['start']} to {cap['end']} ({cap['duration_seconds']} s)"),
        ("Packets", f"{cap['frames']} read, {cap['recognised']} recognised"),
        ("Devices found", summary["assets"]),
        ("Controllers and field devices", summary["controllers"]),
        ("Suggested zones / conduits", f"{summary['zones']} / {summary['conduits']}"),
        ("Findings", ", ".join(f"{k} {v}" for k, v in summary["findings"].items() if v)),
        ("", None),
        ("How to use the sheets", None),
        ("Assets", "Start of an asset register. The grey-blue columns on the right are empty on purpose: fill them in "
                   "after you check each device on site."),
        ("Zones", "Suggested zones. Decide the target security level (SL-T) in your risk assessment."),
        ("Conduits", "Every path between zones that was seen, with protocols. Use it to write firewall rules."),
        ("Findings", "Things worth checking, each tied to IEC 62443-3-3 system requirements, related NCA OTCC "
                     "controls and MITRE ATT&CK for ICS techniques."),
        ("Changes", "Only when a baseline was given: new devices, devices not seen any more, and new connections."),
        ("Conversations", "Every client-server conversation, for detailed review."),
        ("Glossary", "Plain-language meaning of the terms used here, in English and Arabic."),
    ]
    ws.column_dimensions["A"].width = 30
    ws.column_dimensions["B"].width = 100
    for r, (k, v) in enumerate(lines, 1):
        ws.cell(row=r, column=1, value=k).font = Font(bold=True, size=16 if r == 1 else 11)
        if v is not None:
            ws.cell(row=r, column=2, value=v).alignment = Alignment(wrap_text=True, vertical="top")
    # print-ready: the whole width on one A4 page, so no text is cut at the right edge
    ws.page_setup.orientation = "landscape"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0

    # Assets
    ws = wb.create_sheet("Assets")
    rows = [[a[k] for k, _, _ in ASSET_COLUMNS] for a in data["assets"]]
    table(ws, [h for _, h, _ in ASSET_COLUMNS], rows, [w for _, _, w in ASSET_COLUMNS], REGISTER_COLUMNS)
    conf_col = [k for k, _, _ in ASSET_COLUMNS].index("confidence") + 1
    for r in range(2, len(rows) + 2):
        cell = ws.cell(row=r, column=conf_col)
        if cell.value in CONF_FILLS:
            cell.fill = PatternFill("solid", fgColor=CONF_FILLS[cell.value])

    # Zones
    ws = wb.create_sheet("Zones")
    zcols = [("id", "Zone", 7), ("name", "Name", 22), ("level", "Level", 7), ("purpose", "Purpose", 50),
             ("subnets", "Subnets", 18), ("asset_count", "Assets", 8), ("assets", "Members", 60)]
    table(ws, [h for _, h, _ in zcols], [[z[k] for k, _, _ in zcols] for z in data["zones"]],
          [w for _, _, w in zcols], [("Target SL (from risk assessment)", 16), ("Notes", 30)])

    # Conduits
    ws = wb.create_sheet("Conduits")
    ccols = [("id", "Conduit", 8), ("zone_a", "Zone A", 22), ("zone_b", "Zone B", 22), ("direction", "Who starts", 16),
             ("protocols", "Protocols / ports seen", 40), ("operations", "Operations", 26),
             ("cleartext_admin", "Clear-text admin", 16), ("remote_access", "Remote access", 14),
             ("conversations", "Conversations", 10), ("endpoints", "Endpoints", 70)]
    table(ws, [h for _, h, _ in ccols], [[c[k] for k, _, _ in ccols] for c in data["conduits"]],
          [w for _, _, w in ccols], [("Allowed? (yes / no / restrict)", 16), ("Firewall rule / notes", 30)])

    # Findings
    ws = wb.create_sheet("Findings")
    fcols = [("id", "ID", 6), ("severity", "Severity", 10), ("title", "Finding", 34), ("summary", "What was seen", 50),
             ("why", "Why it matters", 50), ("recommendation", "What to do", 50), ("iec62443", "IEC 62443-3-3", 30),
             ("otcc", "Related NCA OTCC controls", 40), ("attack_ics", "MITRE ATT&CK for ICS", 30),
             ("evidence", "Evidence", 70)]
    frows = [[("\n".join(f[k]) if isinstance(f[k], list) else f[k]) for k, _, _ in fcols] for f in data["findings"]]
    table(ws, [h for _, h, _ in fcols], frows, [w for _, _, w in fcols], [("Status", 14), ("Owner", 14)])
    for r, f in enumerate(data["findings"], 2):
        ws.cell(row=r, column=2).fill = PatternFill("solid", fgColor=SEV_FILLS[f["severity"]])

    # Changes since a baseline (only when --baseline was used)
    if data.get("changes"):
        ws = wb.create_sheet("Changes")
        kcols = [("change", "Change", 20), ("item", "Device or connection", 50), ("before", "Before", 30),
                 ("now", "Now", 40), ("why_it_matters", "Why it matters", 60)]
        table(ws, [h for _, h, _ in kcols], [[r[k] for k, _, _ in kcols] for r in data["changes"]["rows"]],
              [w for _, _, w in kcols], [("Explained? (yes / no)", 16), ("Notes", 30)])

    # Conversations
    ws = wb.create_sheet("Conversations")
    vcols = [("client", "Client", 30), ("server", "Server", 30), ("protocol", "Protocol", 16),
             ("transport", "Transport", 9), ("port", "Port", 7), ("packets", "Packets", 9), ("bytes", "Bytes", 10),
             ("operations", "Operations", 24), ("details", "Details", 50), ("recognised_by", "Recognised by", 12),
             ("first_seen", "First seen", 21), ("last_seen", "Last seen", 21)]
    table(ws, [h for _, h, _ in vcols], [[v[k] for k, _, _ in vcols] for v in data["conversations"]],
          [w for _, _, w in vcols])

    # Glossary
    ws = wb.create_sheet("Glossary")
    table(ws, ["Term", "Meaning", "المعنى"], [list(g) for g in GLOSSARY], [24, 70, 70])
    for r in range(2, len(GLOSSARY) + 2):
        ws.cell(row=r, column=3).alignment = Alignment(wrap_text=True, vertical="top", horizontal="right",
                                                       readingOrder=2)
    wb.save(path)
    return path
