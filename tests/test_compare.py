"""Baseline comparison between two captures of the same (demo) plant."""

import json

from conftest import ROOT
from pcap2inventory.cli import main

WEEK2 = ROOT / "samples" / "demo-water-plant-week2.pcap"


def test_week2_changes(tmp_path, capsys):
    base = tmp_path / "week1"
    assert main(["demo", "-o", str(base), "-q"]) == 0
    out = tmp_path / "week2"
    assert main([str(WEEK2), "-o", str(out), "--baseline", str(base)]) == 0
    assert "1 new device" in capsys.readouterr().out

    data = json.loads((out / "inventory.json").read_text(encoding="utf-8"))
    rows = data["changes"]["rows"]
    new = [r for r in rows if r["change"] == "New device"]
    assert len(new) == 1 and new[0]["item"] == "192.168.10.77" and "Raspberry Pi" in new[0]["now"]
    gone = {r["item"] for r in rows if r["change"] == "Not seen any more"}
    assert "LAPTOP-OPS07 (10.0.50.23)" in gone
    assert any(r["change"] == "New connection" and "Modbus/TCP" in r["now"] for r in rows)
    assert (out / "changes.csv").exists()
    assert "Changes since the baseline" in (out / "report.html").read_text(encoding="utf-8")

    pi = next(a for a in data["assets"] if a["ip"] == "192.168.10.77")
    assert pi["confidence"] == "low" and "unusual for plant equipment" in pi["evidence"]


def test_bad_baseline_is_a_clear_error(tmp_path, capsys):
    bad = tmp_path / "x.json"
    bad.write_text("{}")
    try:
        main(["demo", "-o", str(tmp_path / "o"), "--baseline", str(bad)])
    except SystemExit as e:
        assert e.code == 2
    assert "not an inventory.json" in capsys.readouterr().err


def test_findings_carry_otcc_and_attack(demo_inventory):
    from pcap2inventory.findings import ATTACK_TITLES, OTCC_TITLES

    for f in demo_inventory.findings:
        assert f.otcc and all(c in OTCC_TITLES for c in f.otcc)
        assert all(t in ATTACK_TITLES for t in f.attack)
    program = next(f for f in demo_inventory.findings if f.title.startswith("Logic changes"))
    assert "T0843" in program.attack
