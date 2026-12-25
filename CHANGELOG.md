# Changelog

## 0.2.0 - 2026-12

- Findings now list related NCA OTCC-1:2022 controls and MITRE ATT&CK for ICS techniques, in every output.
- `--baseline`: compare with an earlier report (new devices, role or MAC changes, new connections, devices not seen
  any more), with a second demo capture (`demo-water-plant-week2.pcap`) to try it.
- Services are only counted when the server answered; unanswered attempts no longer invent Telnet/FTP services,
  silent target addresses are not listed as devices, and many unanswered attempts raise *Possible network scanning*.
- Hobby-board and randomised MAC addresses lower a device's confidence with an explanation.
- Clearer zone-level Mermaid diagram in `report.md`; reading guide and section links in the HTML report.
- Excel sheets print on A4 landscape; the browser page can now download the Excel workbook too.
- Fixed: device role labels in the HTML report's zones diagram were cut off on the left (the report's
  right-to-left style for Arabic text leaked into the diagram). The "About this analysis" list no longer runs off
  narrow phone screens. Printing: the HTML report prints on A4 landscape with the diagram and wide tables fitted to
  the page (they were cut off at the right edge), and the Excel "Read me" sheet fits the page width. CI prints the
  demo reports and fails if any text is cut or touches the page edge (`scripts/check_print.py`). Phone layout: download links wrap, the diagram scrolls sideways, empty cells sort last.
- Fixed: VLANs of routed hosts, trailing commas in vendor names.
- GitHub Pages workflow for the browser page and sample reports; capture guide; real screenshots in the README.

## 0.1.0 - 2026-12

- Dependency-free pcap and pcapng reader (also gzip-compressed, Ethernet, VLAN, Linux cooked, raw IP).
- Protocol decoders for Modbus/TCP, S7comm (and S7comm-plus detection), DNP3, EtherNet/IP and CIP, BACnet/IP, OPC UA,
  IEC 60870-5-104, PROFINET DCP, IEC 61850 GOOSE/SV, LLDP, DNS and DHCP, plus a port registry of 50 OT and IT protocols.
- Asset inventory with MAC vendors (IEEE OUI), device identity from the traffic, router-aware MAC attribution.
- Suggested roles with confidence and evidence; draft IEC 62443 zones and conduits; plain-language findings mapped to
  IEC 62443-3-3 system requirements.
- Outputs: self-contained HTML report with a zone diagram, Excel workbook, CSV, JSON and Markdown with Mermaid.
- Synthetic demo capture of a fictional water treatment plant, browser page that runs the tool with no install,
  tests and CI.
