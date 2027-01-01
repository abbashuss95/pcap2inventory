"""Excel workbook in the style of the OT Asset Inventory (ot-asset-register-kit).

Working sheets are in English only: title in row 1, notes in rows 2-3, headers in row 4 coloured by priority, data
from row 5. Grey headers are filled from the capture; coloured headers are filled in on site. Explanations live on
the Field Guide sheet, which is written in English (inventory_EN.xlsx) or Arabic (inventory_AR.xlsx).
"""

from __future__ import annotations

import re
from pathlib import Path

from ..glossary import GLOSSARY
from .field_guide import (
    ASSET_COLUMNS,
    CHANGE_COLUMNS,
    CONDUIT_COLUMNS,
    CONVERSATION_COLUMNS,
    FINDING_COLUMNS,
    GUIDE,
    LEVEL_LABELS,
    NAVY,
    PRIORITY_COLOUR,
    SHEETS,
    ZONE_COLUMNS,
)

FONT = "Calibri"
GREY_TAB = "A6A6A6"
BORDER = "BFBFBF"
PINK = "FCE4E4"
FIRST = 5            # first data row
EXTRA_ROWS = 200     # drop-downs and highlights reach this far below the data, for devices added by hand
MAX_CELL = 32000     # Excel holds at most 32,767 characters in a cell
# characters that are not allowed in the XML of an .xlsx file (they can come from network payloads)
_ILLEGAL = re.compile(r"[\000-\010\013\014\016-\037]")

FILES = {"en": "inventory_EN.xlsx", "ar": "inventory_AR.xlsx"}


def _text(v):
    """A value safe to store in a cell: no XML-illegal characters, not too long."""
    if isinstance(v, (list, tuple)):
        v = "; ".join(str(x) for x in v)
    if isinstance(v, str):
        v = _ILLEGAL.sub("", v)
        if len(v) > MAX_CELL:
            v = v[:MAX_CELL - 20] + " ... (cut)"
    return v


def _cap(v):
    return v[:1].upper() + v[1:] if isinstance(v, str) else v


def _level(v):
    return LEVEL_LABELS.get(v, "") if isinstance(v, int) and not isinstance(v, bool) else ""


def _lines(text, width):
    return max(1, -(-int(len(str(text or "")) * 1.1) // max(width, 1)))


def _height(lines):
    return round((13.5 * lines + 2) / 0.75) * 0.75


class _Styles:
    def __init__(self):
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

        side = Side(style="thin", color=BORDER)
        self.Alignment, self.Font, self.PatternFill = Alignment, Font, PatternFill
        self.border = Border(left=side, right=side, top=side, bottom=side)
        self.title = Font(name=FONT, size=16, bold=True, color=NAVY)
        self.note = Font(name=FONT, size=9, italic=True, color="595959")
        self.body = Font(name=FONT, size=10)
        self.bold = Font(name=FONT, size=10, bold=True)
        self.head_font = Font(name=FONT, size=10, bold=True, color="FFFFFF")
        self.fills = {p: PatternFill("solid", fgColor=c) for p, c in PRIORITY_COLOUR.items()}
        self.navy = PatternFill("solid", fgColor=NAVY)
        self.center = Alignment(horizontal="center", vertical="center", wrap_text=True)
        self.vcenter = Alignment(vertical="center")
        self.pri_font = {p: Font(name=FONT, size=10, bold=True, color=c) for p, c in PRIORITY_COLOUR.items()}


def _put(ws, row, col, value, font, border=None, alignment=None):
    cell = ws.cell(row=row, column=col)
    value = _text(value)
    cell.value = value
    if isinstance(value, str) and value.startswith("="):
        cell.data_type = "s"   # text from the capture is stored as text, never as a formula
    cell.font = font
    if border is not None:
        cell.border = border
    if alignment is not None:
        cell.alignment = alignment
    return cell


def _print_setup(ws, repeat_header=True):
    ws.page_setup.orientation = "landscape"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    if repeat_header:
        ws.print_title_rows = "4:4"


def _protect(ws):
    """Protected without a password; sorting, filtering and column widths still work."""
    ws.protection.sheet = True
    ws.protection.autoFilter = False
    ws.protection.sort = False
    ws.protection.formatColumns = False


def _sheet(wb, st, title, notes, columns, rows, freeze, *, tab, comments=None, lists=None, pink=(), bold_red=(),
           amber=()):
    """One working sheet: title row 1, notes rows 2-3, headers row 4, data from row 5."""
    from openpyxl.comments import Comment
    from openpyxl.formatting.rule import CellIsRule, FormulaRule
    from openpyxl.utils import get_column_letter as col_letter
    from openpyxl.worksheet.datavalidation import DataValidation

    ws = wb.create_sheet(title)
    ws.sheet_properties.tabColor = "FF" + tab
    _put(ws, 1, 1, "OT Asset Inventory from a network capture" if title == "Asset Inventory" else title, st.title)
    for r, text in enumerate(notes[:2], 2):
        _put(ws, r, 1, text, st.note)
    heads = [c[1] for c in columns]
    for c, col in enumerate(columns, 1):
        _key, head, width, pri = col[:4]
        cell = _put(ws, 4, c, head, st.head_font, st.border, st.center)
        cell.fill = st.fills[pri]
        ws.column_dimensions[col_letter(c)].width = width
        if comments:
            cm = Comment(f"[{pri}] {comments[c - 1]}", "pcap2inventory")
            cm.width, cm.height = 320, 110
            cell.comment = cm
    ws.row_dimensions[4].height = 32.25
    for r, row in enumerate(rows, FIRST):
        for c, v in enumerate(row, 1):
            _put(ws, r, c, v, st.body, st.border, st.vcenter)
    last_row = FIRST - 1 + max(len(rows), 1)
    reach = FIRST - 1 + len(rows) + EXTRA_ROWS
    ws.freeze_panes = freeze
    ws.auto_filter.ref = f"A4:{col_letter(len(columns))}{last_row}"
    for header, values in (lists or {}).items():
        c = col_letter(heads.index(header) + 1)
        dv = DataValidation(type="list", formula1='"' + ",".join(values) + '"', allow_blank=True)
        dv.showErrorMessage = False
        dv.add(f"{c}{FIRST}:{c}{reach}")
        ws.add_data_validation(dv)
    for header in pink:
        c = col_letter(heads.index(header) + 1)
        ws.conditional_formatting.add(f"{c}{FIRST}:{c}{reach}", FormulaRule(
            formula=[f'AND($A{FIRST}<>"",{c}{FIRST}="")'], fill=st.PatternFill("solid", fgColor=PINK)))
    for headers, word, colour in ((bold_red, "High", PRIORITY_COLOUR["High"]),
                                  (amber, "Medium", PRIORITY_COLOUR["Medium"])):
        for header in headers:
            c = col_letter(heads.index(header) + 1)
            ws.conditional_formatting.add(f"{c}{FIRST}:{c}{reach}", CellIsRule(
                operator="equal", formula=[f'"{word}"'], font=st.Font(bold=True, color=colour)))
    _print_setup(ws)
    return ws


def _values(item: dict, columns, convert=None) -> list:
    convert = convert or {}
    out = []
    for col in columns:
        key = col[0]
        if key is None:
            out.append(None)
            continue
        v = item.get(key, "")
        out.append(convert[key](v) if key in convert else v)
    return out


def _summary(wb, st, data):
    ws = wb.create_sheet("Summary")
    ws.sheet_properties.tabColor = "FF" + GREY_TAB
    cap, summary = data["capture"], data["summary"]
    _put(ws, 1, 1, "Capture Summary", st.title)
    _put(ws, 2, 1, "Facts about the capture and counts from the analysis. The sheet is protected without a password.",
         st.note)
    blocks = [
        ("Capture", "Value", [
            ("Capture file(s)", ", ".join(cap["files"])),
            ("First packet", cap["start"]),
            ("Last packet", cap["end"]),
            ("Duration (seconds)", cap["duration_seconds"]),
            ("Packets read", cap["frames"]),
            ("Packets recognised", cap["recognised"]),
            ("Made by", f"pcap2inventory {data['tool']['version']}"),
        ]),
        ("Results", "Count", [
            ("Devices found", summary["assets"]),
            ("Controllers and field devices", summary["controllers"]),
            ("Suggested zones", summary["zones"]),
            ("Suggested conduits", summary["conduits"]),
        ] + [(f"Findings: {_cap(k)}", v) for k, v in summary["findings"].items()]),
    ]
    changes = data.get("changes")
    if changes:
        blocks.append(("Changes since the baseline", "Count",
                       [("Baseline file(s)", ", ".join(changes["baseline_files"])),
                        ("Baseline period", changes["baseline_period"])]
                       + list(changes["counts"].items())))
    blocks.append(("Devices by suggested role", "Count", list(summary["roles"].items())))
    blocks.append(("Protocols seen", "Packets", list(cap["protocols"].items())))
    r = 4
    for head, head2, rows in blocks:
        for c, text in ((1, head), (2, head2)):
            _put(ws, r, c, text, st.head_font).fill = st.navy
        r += 1
        for label, value in rows:
            _put(ws, r, 1, label, st.body)
            cell = _put(ws, r, 2, value, st.body)
            if isinstance(value, (int, float)):
                cell.number_format = "0.0" if isinstance(value, float) else "0"
                cell.alignment = st.Alignment(horizontal="right")
            r += 1
        r += 1
    ws.column_dimensions["A"].width = 58
    ws.column_dimensions["B"].width = 44
    _print_setup(ws, repeat_header=False)
    _protect(ws)
    return ws


def _guide(wb, st, lang: str, with_changes: bool):
    ws = wb.create_sheet("Field Guide")
    g = GUIDE[lang]
    ar = lang == "ar"
    Al = st.Alignment
    body = Al(horizontal="left", vertical="top", wrap_text=True)
    body_t = Al(horizontal="right", vertical="top", wrap_text=True, readingOrder=2) if ar else body
    head = Al(vertical="top", wrap_text=True)
    help_i = 6 if ar else 5
    for c, w in zip("ABCD", (24, 11, 70, 30), strict=True):
        ws.column_dimensions[c].width = w
    ws.freeze_panes = "A2"
    for c, h in enumerate(("Column", "Priority", g["column_header"], "Example"), 1):
        _put(ws, 1, c, h, st.head_font, alignment=head).fill = st.navy

    def write_row(r, name, pri, text, example):
        _put(ws, r, 1, name, st.body, st.border, body)
        _put(ws, r, 2, pri, st.pri_font.get(pri, st.body), st.border, body)
        _put(ws, r, 3, text, st.body, st.border, body_t)
        _put(ws, r, 4, example, st.body, st.border, body)
        ws.row_dimensions[r].height = _height(max(_lines(text, 70), _lines(name, 24), _lines(example, 30)))

    def wide(r, text, font):
        ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=4)
        _put(ws, r, 1, text, font, alignment=body_t)
        ws.row_dimensions[r].height = _height(_lines(text, 135)) + 1.5

    r = 2
    for col in ASSET_COLUMNS:
        write_row(r, col[1], col[3], col[help_i], col[4])
        r += 1
    r += 1
    for i, t in enumerate(g["tips"]):
        wide(r, t, st.bold if i == 0 else st.body)
        r += 1
    r += 1

    def section(title, rows, header=None):
        nonlocal r
        wide(r, title, st.bold)
        r += 1
        if header:
            for c, h in enumerate(header, 1):
                _put(ws, r, c, h, st.head_font, alignment=head).fill = st.navy
            r += 1
        for row in rows:
            write_row(r, *row)
            r += 1
        r += 1

    sheets = [s for s in SHEETS if with_changes or s[0] != "Changes"]
    section(g["sheets_title"], [(s[0], s[1], s[3 if ar else 2], "") for s in sheets], g["sheets_head"])
    for key, columns in (("zones", ZONE_COLUMNS), ("conduits", CONDUIT_COLUMNS), ("findings", FINDING_COLUMNS),
                         ("changes", CHANGE_COLUMNS), ("conversations", CONVERSATION_COLUMNS)):
        if key == "changes" and not with_changes:
            continue
        section(g[key + "_title"], [(c[1], c[3], c[help_i], c[4]) for c in columns])
    section(g["glossary_title"], [(t, "", ar_text if ar else en_text, "") for t, en_text, ar_text in GLOSSARY],
            g["glossary_head"])
    wide(r, g["note"], st.body)
    _print_setup(ws, repeat_header=False)
    return ws


def write_excel(data: dict, path: Path, lang: str = "en") -> Path:
    """Write one workbook. `lang` is the language of the Field Guide sheet ("en" or "ar")."""
    from openpyxl import Workbook
    from openpyxl.styles import Font

    if lang not in GUIDE:
        raise ValueError(f"lang must be one of {sorted(GUIDE)}")
    st = _Styles()
    wb = Workbook()
    wb._fonts[0] = Font(name=FONT, sz=10, family=2, scheme="minor")   # workbook default font: Calibri 10
    wb.remove(wb.active)
    wb.properties.title = "OT Asset Inventory from a network capture"
    wb.properties.creator = "pcap2inventory"
    help_i = 6 if lang == "ar" else 5
    cap = data["capture"]
    with_changes = bool(data.get("changes"))

    assets = [_values(a, ASSET_COLUMNS, {"confidence": _cap, "level": _level}) for a in data["assets"]]
    _sheet(wb, st, "Asset Inventory", [
        "One row per device seen in the capture, from row 5. Grey headers = filled by pcap2inventory from the "
        "traffic. Coloured headers = fill in on site, by priority: red = High, amber = Medium, green = Low, "
        "navy = reference. Blank red cells turn pink. The Field Guide explains every column.",
        f"Capture: {', '.join(cap['files'])}, {cap['start']} to {cap['end']}. Made by pcap2inventory "
        f"{data['tool']['version']}. Roles, Purdue levels and zones are suggestions: confirm them on site.",
    ], ASSET_COLUMNS, assets, "C5", tab=NAVY, comments=[c[help_i] for c in ASSET_COLUMNS],
        lists={"Criticality": ["High", "Medium", "Low"]},
        pink=[c[1] for c in ASSET_COLUMNS if c[0] is None and c[3] == "High"],
        bold_red=["Criticality"])

    zones = [_values(z, ZONE_COLUMNS, {"level": _level}) for z in data["zones"]]
    _sheet(wb, st, "Zones", [
        "Suggested security zones (IEC 62443), grouped from the roles and subnets seen. Set Target SL in your "
        "risk assessment (IEC 62443-3-2).",
    ], ZONE_COLUMNS, zones, "B5", tab=NAVY, lists={"Target SL": ["SL 1", "SL 2", "SL 3", "SL 4"]})

    conduits = [_values(c, CONDUIT_COLUMNS) for c in data["conduits"]]
    _sheet(wb, st, "Conduits", [
        "Every path seen between two zones. Decide in Allowed? whether to allow it, then write the firewall rule.",
    ], CONDUIT_COLUMNS, conduits, "B5", tab=NAVY, lists={"Allowed?": ["Yes", "No", "Restrict"]},
        pink=["Allowed?"])

    findings = [_values(f, FINDING_COLUMNS, {"severity": _cap}) for f in data["findings"]]
    _sheet(wb, st, "Findings", [
        "Things worth checking, High first. Track each one in Status and Owner. The IEC 62443, OTCC and ATT&CK "
        "columns show related requirements and techniques (OTCC titles are unofficial summaries).",
    ], FINDING_COLUMNS, findings, "B5", tab=NAVY,
        lists={"Status": ["Open", "In progress", "Fixed", "Accepted"]}, bold_red=["Severity"], amber=["Severity"])

    if with_changes:
        ch = data["changes"]
        _sheet(wb, st, "Changes", [
            f"Differences from the baseline {', '.join(ch['baseline_files'])} ({ch['baseline_period']}). "
            "Write in Explained? whether you know the reason.",
        ], CHANGE_COLUMNS, [_values(r, CHANGE_COLUMNS) for r in ch["rows"]], "B5", tab=NAVY,
            lists={"Explained?": ["Yes", "No"]}, pink=["Explained?"])

    _summary(wb, st, data)

    conv = _sheet(wb, st, "Conversations", [
        "Every client-server conversation in the capture, busiest first. The sheet is protected without a password.",
    ], CONVERSATION_COLUMNS, [_values(v, CONVERSATION_COLUMNS) for v in data["conversations"]], "B5", tab=GREY_TAB)
    _protect(conv)

    _guide(wb, st, lang, with_changes)
    wb.active = 0
    wb.save(path)
    return path


def write_excel_pair(data: dict, outdir: Path) -> list[Path]:
    """Write inventory_EN.xlsx and inventory_AR.xlsx: the same sheets, with the Field Guide in English or Arabic."""
    return [write_excel(data, Path(outdir) / name, lang) for lang, name in FILES.items()]
