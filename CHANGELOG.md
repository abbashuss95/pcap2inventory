# Changelog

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
