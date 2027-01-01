import csv
import json

from openpyxl import load_workbook

from conftest import DEMO
from pcap2inventory.cli import demo_capture, main


def test_bundled_demo_matches_samples_copy():
    assert demo_capture().read_bytes() == DEMO.read_bytes()


def test_demo_command_writes_every_output(tmp_path, capsys):
    out = tmp_path / "r"
    assert main(["demo", "-o", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "Engineering workstation" in printed and "report.html" in printed
    for name in ("report.html", "report.md", "inventory_EN.xlsx", "inventory_AR.xlsx", "inventory.json", "assets.csv", "zones.csv",
                 "conduits.csv", "findings.csv", "conversations.csv"):
        assert (out / name).stat().st_size > 0, name

    html = (out / "report.html").read_text(encoding="utf-8")
    assert "<svg" in html and "http://" not in html.split("<body>")[0]  # no external resources in head
    assert "Read this first" in html

    data = json.loads((out / "inventory.json").read_text(encoding="utf-8"))
    assert data["summary"]["assets"] == len(data["assets"]) == 19

    with (out / "assets.csv").open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert {"ip", "mac_vendor", "suggested_role", "confidence", "suggested_zone"} <= set(rows[0])

    wb = load_workbook(out / "inventory_EN.xlsx")
    assert wb.sheetnames == ["Asset Inventory", "Zones", "Conduits", "Findings", "Summary", "Conversations",
                             "Field Guide"]
    headers = [c.value for c in wb["Asset Inventory"][4]]
    assert "Suggested Role" in headers and "Confirmed Role" in headers

    md = (out / "report.md").read_text(encoding="utf-8")
    assert "```mermaid" in md and "flowchart TB" in md


def test_format_selection(tmp_path):
    out = tmp_path / "only"
    assert main([str(DEMO), "-o", str(out), "--format", "csv,json", "-q"]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["assets.csv", "conduits.csv", "conversations.csv",
                                                       "findings.csv", "inventory.json", "zones.csv"]


def test_bad_file_gives_clear_error(tmp_path, capsys):
    bad = tmp_path / "x.pcap"
    bad.write_text("not a capture")
    assert main([str(bad), "-o", str(tmp_path / "o")]) == 2
    assert "not a pcap" in capsys.readouterr().err
