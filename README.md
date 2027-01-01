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
  <img alt="NCA OTCC" src="https://img.shields.io/badge/NCA-OTCC%20references-006C35">
</p>

<p align="center">
  <a href="https://abbashuss95.github.io/pcap2inventory/"><b>Try it in your browser</b></a> ·
  <a href="examples/demo-water-plant/report.md">See a sample report</a> ·
  <a href="#run-it-on-your-computer">Install</a> ·
  <a href="docs/how-it-works.md">How it works</a> ·
  <a href="#ملخص-بالعربي">ملخص بالعربي</a>
</p>

<p align="center"><img src="docs/images/report-zones.png" alt="Zones and conduits diagram from the sample report" width="860"></p>

---

## What is this, in plain words?

Before you can protect an industrial site, you need to know what is on its network: which PLCs, HMIs, engineering
workstations and servers exist, and who talks to whom. Many sites do not have an up-to-date list.

The safe way to build that list is to **record the network traffic** (a *capture*, from a switch mirror port) and study
it afterwards, so nothing is ever sent to the fragile control devices. pcap2inventory reads such a capture and gives you:

| You get | What it is for |
|---|---|
| **An asset list** | Every device seen, its vendor, what it is likely to be (PLC, HMI, engineering workstation...) and *why* the tool thinks so |
| **Draft zones and conduits** | The IEC 62443 way of splitting a site into protected groups and the paths between them, drawn as a diagram |
| **Findings in plain language** | For example *"an office laptop sent a write command straight to a PLC"*, with what to do, the IEC 62443-3-3 requirement, related NCA OTCC controls and MITRE ATT&CK for ICS techniques |
| **An Excel workbook** | A ready start for an asset register, in the same layout as the [OT Asset Inventory](https://github.com/abbashuss95/ot-asset-register-kit): grey columns from the traffic, coloured columns to fill in on site. Comes twice, with the Field Guide in English or Arabic |
| **A change list** (optional) | What is new or gone since an earlier capture of the same site |

```mermaid
flowchart LR
    A["Capture file<br/>.pcap / .pcapng"] --> B["pcap2inventory<br/>reads it, sends nothing"]
    B --> C["Devices and<br/>conversations"]
    C --> D["Suggested roles<br/>PLC, HMI, EWS..."]
    D --> E["Draft zones<br/>and conduits"]
    E --> F["Findings<br/>62443 · OTCC · ATT&CK"]
    F --> G["report.html"]
    F --> H["inventory_EN.xlsx<br/>inventory_AR.xlsx"]
    F --> I["CSV · JSON · report.md"]
```

> [!IMPORTANT]
> Roles and zones are **suggestions** from traffic, not facts. The tool only sees devices that talked during the
> capture. Confirm everything with the people who run the site. Never capture traffic on a site without permission:
> see [the capture guide](docs/capture-guide.md).

## Try it in 2 minutes

All three ways use a demo capture of a **fictional** water treatment plant, so you need no data of your own.

### 1. Look at the results (nothing to install)

- **[Sample report on GitHub](examples/demo-water-plant/report.md):** findings, diagram and tables, drawn right here.
- **Full HTML report:** download [`report.html`](examples/demo-water-plant/report.html) and open it in any browser,
  or view it online at <https://abbashuss95.github.io/pcap2inventory/examples/demo-water-plant/report.html>.
- **Excel workbook:** download [`inventory_EN.xlsx`](examples/demo-water-plant/inventory_EN.xlsx) (Field Guide in
  English) or [`inventory_AR.xlsx`](examples/demo-water-plant/inventory_AR.xlsx) (Field Guide in Arabic).
- **Change list:** [the same plant one week later](examples/demo-week2-changes/report.md), compared with the first capture.

### 2. Run it in your browser (nothing to install)

Open **<https://abbashuss95.github.io/pcap2inventory/>**, click **Analyse the demo capture**, or choose your own
`.pcap` file. The analysis runs inside your browser tab: **your file is never uploaded**. You can download every
output, Excel included. (Offline? Download [`web/pcap2inventory-web.html`](web/pcap2inventory-web.html) and open it;
it needs internet once to load Python.)

<p align="center"><img src="docs/images/browser-page.png" alt="The browser version after analysing the demo capture" width="760"></p>

### Run it on your computer

You need Python 3.10 or newer ([python.org](https://www.python.org/downloads/)).

**Step 1. Install**

```bash
pip install git+https://github.com/abbashuss95/pcap2inventory.git
```

**Step 2. Run the demo**

```bash
pcap2inventory demo --open
```

You will see this, and your browser opens the report:

<p align="center"><img src="docs/images/terminal-demo.png" alt="Command-line output of pcap2inventory demo" width="700"></p>

**Step 3. Analyse your own capture**

```bash
pcap2inventory my-capture.pcapng -o my-site
```

**Step 4 (later). Compare with an earlier capture**

```bash
pcap2inventory next-month.pcapng -o my-site-2 --baseline my-site
```

Every run writes a folder with `report.html`, `inventory_EN.xlsx`, `inventory_AR.xlsx`, CSV files, `inventory.json`
and `report.md`.

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/abbashuss95/pcap2inventory?quickstart=1)
also works: it installs everything and builds the demo report in a cloud workspace.

## What the results look like

### The HTML report

One page that opens offline, and prints cleanly on A4 landscape. It starts with a summary and a short *how to read
this report*:

<p align="center"><img src="docs/images/report-summary.png" alt="Report summary" width="820"></p>

**Findings** come first, most serious at the top. Each says what was seen, why it matters and what to do, with
references for GRC teams:

<p align="center"><img src="docs/images/report-findings.png" alt="Findings with IEC 62443, NCA OTCC and ATT&CK for ICS references" width="820"></p>

The **asset table** can be sorted and filtered. Every role comes with its evidence and a confidence level:

<p align="center"><img src="docs/images/report-assets.png" alt="Asset table" width="820"></p>

With `--baseline`, a **Changes** section lists new devices, new connections and devices not seen any more. In the
demo, an unknown Raspberry Pi appears on the control network a week later:

<p align="center"><img src="docs/images/report-changes.png" alt="Changes since the baseline" width="820"></p>

### The Excel workbook

The workbook has the same layout as the OT Asset Inventory in
[ot-asset-register-kit](https://github.com/abbashuss95/ot-asset-register-kit): a title in row 1, notes in rows 2-3,
headers in row 4 and one row per device from row 5, in Calibri 10.

- **Header colours:** grey = filled by pcap2inventory from the traffic. The coloured columns on the right are for you
  to fill on site, by priority: red = High (*Confirmed Role, Model, Criticality, Physical Location*), amber = Medium,
  green = Low. Navy = reference (Purdue level, zone, standards). A blank red cell turns pink.
- **Sheets:** *Asset Inventory, Zones, Conduits, Findings* (and *Changes* with `--baseline`) have navy tabs and take
  your input. *Summary* and *Conversations* have grey tabs and are protected without a password, so nobody types over
  them by mistake. The *Field Guide* explains every column, gives tips and holds the glossary.
- **Two files:** the working sheets are in English only. `inventory_EN.xlsx` has the Field Guide in English and
  `inventory_AR.xlsx` in Arabic; everything else is the same.
- Every sheet prints on A4 landscape.

<p align="center"><img src="docs/images/excel-assets.png" alt="Asset Inventory sheet" width="820"></p>
<p align="center"><img src="docs/images/excel-zones.png" alt="Zones sheet" width="820"></p>
<p align="center"><img src="docs/images/excel-field-guide-ar.png" alt="Field Guide sheet in Arabic" width="820"></p>

### What the demo finds

19 devices, 6 zones and 7 conduits, and these findings (the mistakes are in the demo on purpose):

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

See [samples/README.md](samples/README.md) for everything in the demo capture.

## Who is it for?

| You are | Start with | What you get |
|---|---|---|
| New to OT security | The sample report, then the browser page | A realistic plant to explore: what PLCs and HMIs look like on the wire, and what typical mistakes look like |
| GRC, compliance or audit | `inventory_EN.xlsx` or `inventory_AR.xlsx` | An asset register to complete, a zones sheet with a column for target security levels, a conduits sheet to review firewall rules, and findings tied to IEC 62443-3-3 and NCA OTCC |
| OT security engineer | The CLI on approved captures | Fast passive discovery with evidence per device, router-aware MAC handling, protocol operations (writes, downloads, stops) and change tracking |
| Tool builder | `inventory.json` or the Python API | Clean data for a CMDB, a GRC platform or your own scripts |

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
| **NCA OTCC** | Saudi Operational Technology Cybersecurity Controls (OTCC-1:2022). |
| **ATT&CK for ICS** | MITRE's catalogue of attacker techniques against industrial systems, such as *T0843 Program Download*. |
| **OUI** | The first half of a MAC address, registered to the manufacturer. Used to name the vendor. |
| **SPAN / mirror port** | A switch port that copies traffic to a sensor or laptop so it can be recorded. |

The HTML report includes a longer glossary in English and Arabic, and the Excel Field Guide has it in its language.

## FAQ

**Is it safe to run on a plant?** pcap2inventory never touches the network: it only reads a file. Getting the
capture is the step that needs care and permission, see the [capture guide](docs/capture-guide.md).

**Does my capture leave my computer?** No. The command line works offline. The browser page analyses the file inside
the tab and uploads nothing.

**Why is a device "Unknown" or "low confidence"?** It sent too little traffic during the capture, or only on ports
that could not be confirmed. Capture for longer, and check it on site.

**A device shows the wrong vendor.** Devices behind a router show the router's MAC address, so the tool leaves their
vendor empty instead of guessing. Capture on the device's own network to see it.

**How big a capture can it handle?** It keeps only totals in memory, so large files work; it prints progress every
250,000 packets. Split very large captures with Wireshark's `editcap` if you want faster partial results.

**Can I use the zones as my IEC 62443 design?** Use them as a first draft for a workshop. A real design comes from a
risk assessment (IEC 62443-3-2) with the site's owners.

---

# For engineers

## Outputs

| File | Contents |
|---|---|
| `report.html` | One self-contained page: summary, findings, zone diagram (SVG), sortable and filterable tables, glossary. Loads nothing from the internet. |
| `inventory_EN.xlsx`, `inventory_AR.xlsx` | Asset Inventory, Zones, Conduits, Findings (and Changes), Summary, Conversations, Field Guide. The same workbook with the Field Guide in English or Arabic. Print-ready. |
| `assets.csv`, `zones.csv`, `conduits.csv`, `findings.csv`, `conversations.csv`, `changes.csv` | The same tables as CSV. |
| `inventory.json` | Everything, for scripts. Also the input for `--baseline`. |
| `report.md` | Summary with a Mermaid diagram that GitHub, GitLab and many wikis render. |

## Command line

```text
pcap2inventory CAPTURE [CAPTURE ...] [-o OUT] [--format html,xlsx,csv,json,md]
               [--baseline REPORT] [--open] [-q]

  CAPTURE     .pcap, .pcapng, or .gz of either; or the word "demo"
  -o OUT      output folder (default: <capture name>-report)
  --format    pick outputs (default: all)
  --baseline  earlier report folder or inventory.json to compare with
  --open      open the HTML report when done
```

## Python API

```python
from pcap2inventory.analyzer import analyze
from pcap2inventory.compare import load_baseline
from pcap2inventory.report import write_all

inv = analyze(["site-a.pcapng"])
for a in inv.asset_list():
    print(a.id, a.ip, a.vendor, a.role, a.confidence, a.zone)
write_all(inv, "site-a-report", baseline=load_baseline("site-a-last-quarter"))
```

## What it recognises

Payload decoding (operations and device identity): **Modbus/TCP, S7comm, S7comm-plus, DNP3, EtherNet/IP and CIP,
BACnet/IP, OPC UA, IEC 60870-5-104, PROFINET DCP, IEC 61850 GOOSE/SV, LLDP, DNS, DHCP.** Recognised by port: Omron
FINS, MELSEC, HART-IP, Niagara Fox, CODESYS, GE SRTP, PCWorx, ProConOS, MQTT, and about 25 IT protocols (RDP, VNC,
Telnet, SSH, SMB, FTP, TFTP, HTTP, SNMP, databases...).

How roles, zones, findings and comparisons are worked out, rule by rule: **[docs/how-it-works.md](docs/how-it-works.md)**.

## Design choices

- **No dependencies for the analysis.** The pcap/pcapng reader and all decoders are plain Python, so the same code
  runs on a locked-down engineering laptop and in the browser page. `openpyxl` is only used for the Excel file.
- **Evidence for every claim.** Each role lists why it was chosen and how sure the tool is.
- **Only real services count.** A service is credited only when the server answered, so scans and retries to dead
  devices do not invent services (and many unanswered attempts raise a scanning finding instead).
- **Router-aware.** A router's MAC address is not mistaken for the vendor of every host behind it.
- **Plain language first.** Findings say what was seen, why it matters and what to do, then cite standards.

## Project layout

| Path | What it holds |
|---|---|
| `pcap2inventory/pcapread.py`, `decode.py` | Capture reader and header decoding |
| `pcap2inventory/protocols/` | Protocol registry and payload decoders |
| `pcap2inventory/analyzer.py` | Assets and conversations |
| `pcap2inventory/roles.py`, `zones.py`, `findings.py`, `compare.py` | Roles, zones and conduits, findings, baseline comparison |
| `pcap2inventory/report/` | HTML, Excel, CSV, JSON and Markdown writers, SVG diagram |
| `pcap2inventory/data/` | IEEE OUI vendor table and the bundled demo capture |
| `samples/` | The demo captures (week 1 and week 2) and their description |
| `examples/` | Reports generated from the demo, committed so you can look without running anything |
| `web/` | The browser page (generated by `scripts/build_web.py`), published on GitHub Pages |
| `docs/` | How it works, capture guide, public datasets, screenshots |
| `scripts/` | Demo generator and build scripts |
| `tests/` | Unit and end-to-end tests |

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
python scripts/make_samples.py && python scripts/build_examples.py && python scripts/build_web.py
```

CI runs the tests on Python 3.10, 3.12 and 3.13, runs the demo, and checks that the demo captures, the examples and
the browser page are reproducible. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Data sources and licenses

- **Code:** MIT, see [LICENSE](LICENSE).
- **Vendor names:** the IEEE Registration Authority MA-L (OUI) public listing, as packaged in
  [netaddr](https://github.com/netaddr/netaddr) 1.3.0 (BSD-3-Clause).
- **OTCC control titles:** short paraphrases from [otcc-mapping](https://github.com/abbashuss95/otcc-mapping)
  (CC BY 4.0). The official NCA text is at [nca.gov.sa](https://nca.gov.sa/en/regulatory-documents/controls-list/otcc/).
- **Demo captures:** generated by this project, CC0. All names and addresses are fictional.
- **Other captures:** see [docs/public-datasets.md](docs/public-datasets.md). None are copied into this repository.

## Prior work and related projects

Inspired by [GRASSMARLIN](https://github.com/nsacyber/GRASSMARLIN) (NSA) and
[ICSPcapViz](https://github.com/cutaway-security/ICSPcapViz) (Cutaway Security). pcap2inventory focuses on what comes
after the map: an asset register, a zones-and-conduits draft and findings for GRC teams.
Related: [otcc-mapping](https://github.com/abbashuss95/otcc-mapping) (NCA OTCC as open data, mapped to IEC 62443).

## ملخص بالعربي

<div dir="rtl">

أداة **pcap2inventory** تقرأ ملف تسجيل ترافيك (PCAP) من شبكة OT، وتطلع منه:

- **قائمة بالأجهزة:** الـ PLC والـ HMI ومحطات الهندسة والسيرفرات، مع الشركة المصنعة لكل جهاز، ودوره المقترح، وسبب الاقتراح.
- **مسودة zones وconduits** حسب معيار IEC 62443، مع رسم واضح.
- **ملاحظات بلغة بسيطة،** مثل "لابتوب من شبكة الشركة أرسل أمر كتابة مباشرة للـ PLC". كل ملاحظة فيها وش تسوي، ومربوطة بمتطلبات IEC 62443‑3‑3، وضوابط OTCC من الهيئة الوطنية للأمن السيبراني، وتقنيات MITRE ATT&CK for ICS.
- **ملف Excel** يصلح بداية لسجل الأصول (asset register) لفريق GRC، بنفس شكل ملف OT Asset Inventory في [ot-asset-register-kit](https://github.com/abbashuss95/ot-asset-register-kit): الأعمدة الرمادية من الترافيك، والملونة تعبيها في الموقع حسب الأولوية. أوراق العمل كلها إنجليزي، والشرح في ورقة Field Guide، والملف يطلع نسختين: `inventory_AR.xlsx` والشرح فيه عربي، و `inventory_EN.xlsx` والشرح فيه إنجليزي.
- **مقارنة بين تسجيلين** تبيّن الأجهزة الجديدة والاتصالات الجديدة.

التحليل passive بالكامل: الأداة تقرأ الملف بس، وما ترسل أي شي للشبكة.

**جرّبها بدون تثبيت:** افتح [صفحة التجربة](https://abbashuss95.github.io/pcap2inventory/) واضغط زر Analyse the demo capture، وملفك ما يطلع من جهازك. أو شوف [التقرير الجاهز](examples/demo-water-plant/report.md).

**على جهازك:** ثبّتها وشغّل التجربة بهذين الأمرين:

</div>

```bash
pip install git+https://github.com/abbashuss95/pcap2inventory.git
pcap2inventory demo --open
```

<div dir="rtl">

قبل ما تسجّل ترافيك من أي موقع، خذ موافقة مكتوبة، واقرأ [دليل التسجيل](docs/capture-guide.md).

</div>

## Author

Abbas Alhamed, OT cybersecurity engineer. Built on lab and synthetic data only.
