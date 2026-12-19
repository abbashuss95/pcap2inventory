import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

DEMO = ROOT / "samples" / "demo-water-plant.pcap"


@pytest.fixture(scope="session")
def demo_inventory():
    from pcap2inventory.analyzer import analyze

    return analyze(DEMO)


@pytest.fixture(scope="session")
def by_name(demo_inventory):
    out = {}
    for a in demo_inventory.asset_list():
        out[a.name or a.ip or a.mac] = a
    return out
