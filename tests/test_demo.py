"""End-to-end expectations on the bundled demo capture."""


def test_counts(demo_inventory):
    s = demo_inventory.stats
    assert s.frames > 2000
    assert s.classified == s.frames  # every frame in the demo belongs to a known protocol
    assert len(demo_inventory.assets) == 19


def test_roles(by_name):
    expect = {
        "plc-intake": "Controller (PLC / RTU / IED)",
        "plc-filter": "Controller (PLC / RTU / IED)",
        "plc-pump": "Controller (PLC / RTU / IED)",
        "rtu-reservoir": "Controller (PLC / RTU / IED)",
        "rio-filter": "Field device / remote I/O",
        "et200sp-intake": "Field device / remote I/O",
        "hmi-01": "HMI / SCADA server",
        "hmi-02": "HMI / SCADA server",
        "ews-01": "Engineering workstation",
        "hist-01": "Historian / database server",
        "dc-01": "Infrastructure server (DNS / NTP / directory)",
        "bas-ctrl-01": "Building automation controller",
        "bas-ws-01": "Building automation workstation",
        "LAPTOP-OPS07": "Unrecognised industrial client",
        "sw-core-01": "Network device",
    }
    for name, role in expect.items():
        assert by_name[name].role == role, name


def test_vendors_and_identity(by_name):
    assert by_name["plc-intake"].vendor.startswith("Siemens")
    assert by_name["plc-pump"].vendor == "Rockwell Automation"
    assert by_name["plc-pump"].identity["product"].startswith("1756-L83E")
    assert by_name["plc-filter"].identity["vendor"] == "Schneider Electric"
    assert by_name["rio-filter"].vendor.startswith("WAGO")


def test_router_is_not_mistaken_for_a_host(demo_inventory, by_name):
    routers = [a for a in demo_inventory.asset_list() if a.role == "Router / gateway"]
    assert len(routers) == 1 and routers[0].vendor.startswith("Cisco")
    # cross-subnet hosts keep their own MAC learnt from ARP, not the router's
    assert by_name["hmi-01"].mac == "d4:be:d9:20:00:11"


def test_zones(demo_inventory):
    names = sorted(z.name for z in demo_inventory.zones)
    assert names == ["Basic control", "Building automation", "Enterprise IT", "External / internet",
                     "Site operations", "Supervisory control"]


def test_iso_tsap_is_folded_into_s7(by_name):
    assert "ISO-TSAP" not in by_name["plc-intake"].served
    assert "S7comm" in by_name["plc-intake"].served


def test_findings(demo_inventory):
    titles = [f.title for f in demo_inventory.findings]
    assert "Control commands from an unexpected device" in titles
    assert "Remote access into OT from IT or the internet" in titles
    assert "OPC UA used without security" in titles
    assert "Unencrypted management services on OT devices" in titles
    assert "Logic changes, stops or restarts were seen" in titles
    assert any(t.startswith("OT zone talks to the internet") for t in titles)
    assert any(t == "Enterprise IT reaches Basic control directly" for t in titles)
    sev = [f.severity for f in demo_inventory.findings]
    assert sev == sorted(sev, key=["high", "medium", "low", "info"].index)
    for f in demo_inventory.findings:
        assert f.sr and f.evidence
