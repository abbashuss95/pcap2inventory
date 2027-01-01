"""Printing must never cut text at the page edge (the HTML report and the Excel workbook)."""

import re

import openpyxl

from pcap2inventory.report.html import CSS


def _print_css() -> str:
    start = CSS.index("@media print{")
    depth, i = 0, start + len("@media print")
    while True:
        depth += {"{": 1, "}": -1}.get(CSS[i], 0)
        i += 1
        if depth == 0:
            return CSS[start:i]


def test_html_report_has_page_margins():
    m = re.search(r"@page\{[^}]*margin:(\d+)mm", CSS)
    assert m and int(m.group(1)) >= 10


def test_html_report_keeps_side_space_even_without_printer_margins():
    m = re.search(r"body\{[^}]*padding:0 (\d+)mm", _print_css())
    assert m and int(m.group(1)) >= 5


def test_wide_parts_are_fitted_not_cut_when_printed():
    css = _print_css()
    assert ".tw{max-height:none;overflow:visible" in css
    assert ".diag{overflow:visible}" in css
    assert ".diag svg{min-width:0;width:100%" in css


def test_every_excel_sheet_fits_the_page_width(tmp_path, demo_inventory):
    from pcap2inventory.report import write_all

    write_all(demo_inventory, tmp_path, formats=("xlsx",))
    for name in ("inventory_EN.xlsx", "inventory_AR.xlsx"):
        wb = openpyxl.load_workbook(tmp_path / name)
        for ws in wb.worksheets:
            assert ws.sheet_properties.pageSetUpPr.fitToPage, ws.title
            assert ws.page_setup.fitToWidth == 1, ws.title
            assert min(ws.page_margins.left, ws.page_margins.right) >= 0.25, ws.title
