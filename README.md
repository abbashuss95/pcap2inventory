<h1 align="center">pcap2inventory</h1>

<p align="center">
  <b>Turn a network capture from an OT site into an asset inventory and a draft IEC 62443 zones-and-conduits model.</b><br>
  Passive · offline · one command · Excel and HTML outputs that GRC teams can use
</p>

<p align="center">
  <a href="https://github.com/abbashuss95/pcap2inventory/actions/workflows/ci.yml"><img alt="ci" src="https://github.com/abbashuss95/pcap2inventory/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-blue">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green"></a>
  <img alt="IEC 62443" src="https://img.shields.io/badge/IEC%2062443-zones%20%26%20conduits-1f3a5f">
</p>

<p align="center"><img src="docs/images/zones-diagram.png" alt="Suggested zones and conduits for the demo water plant" width="820"></p>

---

## Try it in 2 minutes

Pick whichever suits you. All three use a demo capture of a **fictional** water treatment plant.

**1. Just look (nothing to install).** Open [`examples/demo-water-plant/report.md`](examples/demo-water-plant/report.md)
here on GitHub: the zone diagram draws itself. Or download
[`report.html`](examples/demo-water-plant/report.html) (full report, opens in any browser) and
[`inventory.xlsx`](examples/demo-water-plant/inventory.xlsx) (asset register for Excel).

**2. Run it in your browser (nothing to install).** Download
[`web/pcap2inventory-web.html`](web/pcap2inventory-web.html), open it, and click **Analyse the demo capture**. You can
also drop your own `.pcap` file on it. The analysis runs inside the browser tab; your file is never uploaded.

**3. Run it on your computer** (Python 3.10 or newer):

```bash
pip install git+https://github.com/abbashuss95/pcap2inventory.git
pcap2inventory demo --open
```

Then try your own capture:

```bash
pcap2inventory my-capture.pcapng
```

You get a folder with `report.html`, `inventory.xlsx`, CSV files, `inventory.json` and `report.md`.

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/abbashuss95/pcap2inventory?quickstart=1)
also works: it installs everything and builds the demo report for you.

## What is this, in plain words?

Before you can protect an industrial site, you need to know what is on its network: which PLCs, HMIs, engineering
workstations and servers exist, and who talks to whom. Many sites do not have an up-to-date list.

One safe way to build that list is to **record the network traffic** (a *capture*, from a switch mirror port) and study
it afterwards. Nothing is sent to the fragile control devices. pcap2inventory reads such a capture and gives you:

- **An asset list:** every device seen, its vendor, what it is likely to be (PLC, HMI, engineering workstation...),
  and *why* the tool thinks so.
- **A first draft of zones and conduits:** the IEC 62443 way of splitting a site into protected groups and the paths
  between them.
- **Findings in plain language:** for example *"an office laptop sent a write command straight to a PLC"*, each linked
  to the IEC 62443-3-3 requirement it relates to.

> [!IMPORTANT]
> Roles and zones are **suggestions** from traffic, not facts. The tool only sees devices that talked during the
> capture. Confirm everything with the people who run the site. Never capture traffic on a site without permission.

## ملخص بالعربي

<div dir="rtl">

**pcap2inventory** أداة تقرأ ملف تسجيل ترافيك (PCAP) من شبكة OT وتطلع منه قائمة بالأجهزة (PLC، HMI، محطات
الهندسة، السيرفرات) مع الشركة المصنعة لكل جهاز، ومسودة zones وconduits حسب IEC 62443، وملاحظات واضحة مثل
"لابتوب من شبكة الشركة أرسل أمر كتابة مباشرة للـ PLC". التحليل passive بالكامل: الأداة تقرأ الملف بس وما ترسل أي
شي للشبكة. جرّبها بدون تثبيت من صفحة المتصفح في مجلد `web`، أو شوف التقرير الجاهز في مجلد `examples`. المخرجات
فيها ملف Excel يصلح بداية لسجل الأصول (asset register) لفريق GRC.

</div>

## Who is it for?

| You are | Start with | What you get |
|---|---|---|
| New to OT security | The demo report, then the browser page | A real-looking plant to explore: what PLCs and HMIs look like on the wire, and what typical mistakes look like |
| GRC, compliance or audit | `inventory.xlsx` | An asset register to complete on site, a zones sheet with a column for target security levels, a conduits sheet to review firewall rules, and findings tied to IEC 62443-3-3 |
| OT security engineer | The CLI on your own lab or approved captures | Fast passive discovery with evidence per device, router-aware MAC handling and protocol operations (writes, downloads, stops) |
| Tool builder | `inventory.json` or the Python API | Clean data to feed a CMDB, a GRC platform or your own scripts |

## What the demo shows

The demo plant has five networks and some mistakes left in on purpose. pcap2inventory finds 19 devices, 6 zones,
7 conduits and these findings:

| Severity | Finding |
|---|---|
| High | Control commands from an unexpected device (an office laptop writes to a PLC) |
| High | Enterprise IT reaches Basic control directly |
| High | Enterprise IT reaches Supervisory control directly |
| High | OT zone talks to the internet (the engineering workstation) |
| High | Remote access into OT from IT (RDP from the laptop) |
| Medium | Unencrypted management services on OT devices (Telnet and HTTP on a PLC) |
| Medium | OPC UA used without security |
| Info | Logic changes, stops or restarts were seen (a download to the Siemens PLC) |

See [samples/README.md](samples/README.md) for what is in the capture.

## Words you'll see

| Term | Meaning |
|---|---|
| **PCAP / capture** | A file that records network traffic, made by Wireshark, tcpdump or a monitoring sensor. |
| **Passive analysis** | Learning about devices only by reading recorded traffic. Nothing is sent to the network. |
| **PLC / RTU / IED** | The controllers that run the physical process (pumps, valves, breakers). |
| **HMI / SCADA** | Operator screens and servers that watch the process and send setpoints. |
| **Engineering workstation** | The computer used to program PLCs. Very powerful, so very important to protect. |
| **Purdue levels** | A common way to layer an industrial network: 0-1 field and control, 2 supervisory, 3 site operations, 4 enterprise IT. |
| **Zone** | IEC 62443: a group of assets with the same security needs, protected as one unit. |
| **Conduit** | IEC 62443: a communication path between two zones, where traffic should be controlled. |
| **SL-T** | Target security level of a zone, decided in the risk assessment (IEC 62443-3-2). |
| **SR** | A system requirement in IEC 62443-3-3, such as *SR 5.1 Network segmentation*. |
| **OUI** | The first half of a MAC address, registered to the manufacturer. Used to name the vendor. |
| **SPAN / mirror port** | A switch port that copies traffic to a sensor or laptop so it can be recorded. |

The HTML report and the Excel workbook include a longer glossary in English and Arabic.

---

# For engineers

## What you get

| File | Contents |
|---|---|
| `report.html` | One self-contained page: summary, findings, zone diagram (SVG), sortable and filterable tables, glossary. Works offline, loads nothing from the internet. |
| `inventory.xlsx` | Sheets: Read me, Assets (with empty *Confirmed role, Owner, Location, Criticality* columns to fill in), Zones (with *Target SL*), Conduits (with *Allowed?*), Findings, Conversations, Glossary. |
| `assets.csv`, `zones.csv`, `conduits.csv`, `findings.csv`, `conversations.csv` | The same tables as CSV. |
| `inventory.json` | Everything, for scripts and integrations. |
| `report.md` | Summary with a Mermaid diagram that GitHub, GitLab and many wikis render. |

## Command line

```text
pcap2inventory CAPTURE [CAPTURE ...] [-o OUT] [--format html,xlsx,csv,json,md] [--open] [-q]

  CAPTURE     .pcap, .pcapng, or .gz of either; or the word "demo"
  -o OUT      output folder (default: <capture name>-report)
  --format    pick outputs (default: all)
  --open      open the HTML report when done
```

Several files are analysed together, for example captures from two mirror ports of the same site.

## Python API

```python
from pcap2inventory.analyzer import analyze
from pcap2inventory.report import write_all

inv = analyze(["site-a.pcapng"])
for a in inv.asset_list():
    print(a.id, a.ip, a.vendor, a.role, a.confidence, a.zone)
write_all(inv, "site-a-report")
```

## What it recognises

Payload decoding (operations and device identity): **Modbus/TCP, S7comm, S7comm-plus, DNP3, EtherNet/IP and CIP,
BACnet/IP, OPC UA, IEC 60870-5-104, PROFINET DCP, IEC 61850 GOOSE/SV, LLDP, DNS, DHCP.** Recognised by port: Omron
FINS, MELSEC, HART-IP, Niagara Fox, CODESYS, GE SRTP, PCWorx, ProConOS, MQTT, and about 25 IT protocols (RDP, VNC,
Telnet, SSH, SMB, FTP, TFTP, HTTP, SNMP, databases...).

How roles, zones and findings are worked out, rule by rule: **[docs/how-it-works.md](docs/how-it-works.md)**.

## Design choices

- **No dependencies for the analysis.** The pcap/pcapng reader and all decoders are plain Python, so the same code
  runs on a locked-down engineering laptop and in the browser page. `openpyxl` is only used for the Excel file.
- **Evidence for every claim.** Each role lists why it was chosen and how sure the tool is.
- **Router-aware.** A router's MAC address is not mistaken for the vendor of every host behind it.
- **Plain language first.** Findings say what was seen, why it matters and what to do, then cite IEC 62443-3-3.

## Project layout

| Path | What it holds |
|---|---|
| `pcap2inventory/pcapread.py`, `decode.py` | Capture reader and header decoding |
| `pcap2inventory/protocols/` | Protocol registry and payload decoders |
| `pcap2inventory/analyzer.py` | Assets and conversations |
| `pcap2inventory/roles.py`, `zones.py`, `findings.py` | Suggested roles, draft zones and conduits, findings |
| `pcap2inventory/report/` | HTML, Excel, CSV, JSON and Markdown writers, SVG diagram |
| `pcap2inventory/data/` | IEEE OUI vendor table and the bundled demo capture |
| `samples/` | The demo capture and its description |
| `examples/` | Reports generated from the demo, committed so you can look without running anything |
| `web/` | The browser page (generated by `scripts/build_web.py`) |
| `scripts/` | Demo generator and build scripts |
| `tests/` | Unit and end-to-end tests |

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
python scripts/build_examples.py && python scripts/build_web.py
```

CI runs the tests on Python 3.10, 3.12 and 3.13, runs the demo, and checks that the demo capture, the examples and the
browser page are reproducible. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Data sources and licenses

- **Code:** MIT, see [LICENSE](LICENSE).
- **Vendor names:** the IEEE Registration Authority MA-L (OUI) public listing, as packaged in
  [netaddr](https://github.com/netaddr/netaddr) 1.3.0 (BSD-3-Clause).
- **Demo capture:** generated by this project, CC0. All names and addresses are fictional.
- **Other captures:** see [docs/public-datasets.md](docs/public-datasets.md). None are copied into this repository.

## Prior work

Inspired by [GRASSMARLIN](https://github.com/nsacyber/GRASSMARLIN) (NSA) and
[ICSPcapViz](https://github.com/cutaway-security/ICSPcapViz) (Cutaway Security). pcap2inventory focuses on what comes
after the map: an asset register, a zones-and-conduits draft and IEC 62443 findings.

## Author

Abbas Alhamed, OT cybersecurity engineer. Built on lab and synthetic data only.
