"""The Excel workbook follows the layout of the OT Asset Inventory (ot-asset-register-kit)."""

import copy
import re

import openpyxl
import pytest

from pcap2inventory.report import inventory_to_dict, write_all
from pcap2inventory.report.excel import write_excel
from pcap2inventory.report.field_guide import ASSET_COLUMNS, PRIORITY_COLOUR

ARABIC = re.compile(r"[\u0600-\u06FF]")
WORKING = ["Asset Inventory", "Zones", "Conduits", "Findings", "Changes", "Summary", "Conversations"]


@pytest.fixture(scope="module")
def books(tmp_path_factory, demo_inventory):
    from conftest import ROOT
    from pcap2inventory.analyzer import analyze
    from pcap2inventory.compare import load_baseline

    base = tmp_path_factory.mktemp("base")
    write_all(demo_inventory, base, formats=("json",))
    out = tmp_path_factory.mktemp("xlsx")
    week2 = analyze(ROOT / "samples" / "demo-water-plant-week2.pcap")
    write_all(week2, out, formats=("xlsx",), baseline=load_baseline(base))
    return {lang: openpyxl.load_workbook(out / f"inventory_{lang.upper()}.xlsx") for lang in ("en", "ar")}


def test_two_files_with_the_same_sheets(books):
    assert books["en"].sheetnames == books["ar"].sheetnames == [
        "Asset Inventory", "Zones", "Conduits", "Findings", "Changes", "Summary", "Conversations", "Field Guide"]


def test_only_the_field_guide_differs(books):
    for name in WORKING:
        en, ar = books["en"][name], books["ar"][name]
        for row_en, row_ar in zip(en.iter_rows(values_only=True), ar.iter_rows(values_only=True), strict=True):
            assert row_en == row_ar, name
    assert books["en"]["Field Guide"]["C1"].value != books["ar"]["Field Guide"]["C1"].value


def test_working_sheets_are_english_only(books):
    for lang in ("en", "ar"):
        for name in WORKING:
            for row in books[lang][name].iter_rows(values_only=True):
                for v in row:
                    assert not (isinstance(v, str) and ARABIC.search(v)), (lang, name, v)
    assert any(isinstance(v, str) and ARABIC.search(v)
               for row in books["ar"]["Field Guide"].iter_rows(values_only=True) for v in row)


def test_layout_matches_the_asset_inventory(books):
    wb = books["en"]
    for name in WORKING:
        ws = wb[name]
        assert ws["A1"].font.sz == 16 and ws["A1"].font.b, name
        assert ws["A2"].font.i and ws["A2"].font.sz == 9, name
    for name in ["Asset Inventory", "Zones", "Conduits", "Findings", "Changes", "Conversations"]:
        ws = wb[name]
        assert ws["A4"].value and ws["A4"].font.color.rgb.endswith("FFFFFF"), name
        assert ws["A4"].font.name == "Calibri" and ws["A4"].font.sz == 10, name
        assert ws["A5"].value, name
        assert ws.auto_filter.ref.startswith("A4:"), name
        assert ws.freeze_panes == ("C5" if name == "Asset Inventory" else "B5"), name
    ws = wb["Asset Inventory"]
    for i, col in enumerate(ASSET_COLUMNS, 1):
        assert ws.cell(4, i).value == col[1]
        assert ws.cell(4, i).fill.fgColor.rgb.endswith(PRIORITY_COLOUR[col[3]])
    guide = wb["Field Guide"]
    assert [guide.cell(1, c).value for c in (1, 2, 4)] == ["Column", "Priority", "Example"]
    assert guide.freeze_panes == "A2"
    assert guide.sheet_properties.tabColor is None


def test_tabs_and_protection(books):
    wb = books["en"]
    for name in ["Asset Inventory", "Zones", "Conduits", "Findings", "Changes"]:
        assert wb[name].sheet_properties.tabColor.rgb.endswith("1F3864"), name
        assert not wb[name].protection.sheet, name
    for name in ["Summary", "Conversations"]:
        ws = wb[name]
        assert ws.sheet_properties.tabColor.rgb.endswith("A6A6A6"), name
        assert ws.protection.sheet and not ws.protection.password, name
    assert all(ws.sheet_state == "visible" for ws in wb.worksheets)


def test_text_from_the_capture_is_never_a_formula(tmp_path, demo_inventory):
    data = copy.deepcopy(inventory_to_dict(demo_inventory))
    data["assets"][0]["name"] = '=HYPERLINK("http://example.invalid","x")'
    data["assets"][0]["device_identity"] = "bad\x00\x07 chars"
    data["assets"][1]["evidence"] = "x" * 40000
    path = write_excel(data, tmp_path / "x.xlsx")
    ws = openpyxl.load_workbook(path)["Asset Inventory"]
    cell = ws["B5"]
    assert cell.data_type == "s" and cell.value.startswith("=HYPERLINK")
    assert ws["F5"].value == "bad chars"
    assert len(ws["J6"].value) < 32767


def test_unknown_language_is_refused(tmp_path, demo_inventory):
    with pytest.raises(ValueError):
        write_excel(inventory_to_dict(demo_inventory), tmp_path / "x.xlsx", lang="fr")


def test_csv_headers_match_the_data_and_empty_files_keep_them(tmp_path, demo_inventory):
    import csv

    from pcap2inventory.report.tabular import FIELDS, write_csvs

    data = inventory_to_dict(demo_inventory)
    for name in ("assets", "zones", "conduits", "findings", "conversations"):
        assert FIELDS[name] == list(data[name][0]), name
    data["conduits"] = []
    write_csvs(data, tmp_path)
    with (tmp_path / "conduits.csv").open(encoding="utf-8") as fh:
        assert next(csv.reader(fh)) == FIELDS["conduits"]
