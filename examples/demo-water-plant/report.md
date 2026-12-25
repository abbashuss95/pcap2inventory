# pcap2inventory report

> Roles, zones and conduits are suggestions from passive traffic analysis. Confirm them with people who know the site before using them in a design or an assessment.

**Capture:** demo-water-plant.pcap · 2026-01-15 08:00:00 UTC to 2026-01-15 08:09:59 UTC · 2075 packets

**Found:** 19 devices · 6 controllers and field devices · 6 suggested zones · 7 conduits · 5 high, 2 medium, 1 info findings

## Suggested zones and conduits

Boxes are suggested zones with their devices; arrows are conduits (who starts the connection points the arrow). Red arrows skip levels, reach the internet, or carry remote access or clear-text admin.

```mermaid
flowchart TB
  Z6["<b>Z6 External / internet</b><br/>203.0.113.10 (Internet)<br/>203.0.113.80 (Internet)"]
  class Z6 ext
  Z5["<b>Z5 Enterprise IT</b> · L4<br/>LAPTOP-OPS07 (Unrecognised client)<br/>10.0.50.40 (IT host)"]
  class Z5 it
  Z4["<b>Z4 Site operations</b> · L3<br/>dc-01 (Infra server)<br/>hist-01 (Historian)"]
  class Z4 ops
  Z3["<b>Z3 Supervisory control</b> · L2<br/>hmi-01 (HMI / SCADA)<br/>hmi-02 (HMI / SCADA)<br/>ews-01 (Engineering WS)"]
  class Z3 sup
  Z1["<b>Z1 Basic control</b> · L1<br/>plc-intake (Controller)<br/>plc-filter (Controller)<br/>plc-pump (Controller)<br/>rio-filter (I/O)<br/>rtu-reservoir (Controller)<br/>et200sp-intake (I/O)<br/>+1 more"]
  class Z1 ctl
  Z2["<b>Z2 Building automation</b> · L1<br/>bas-ctrl-01 (BAS controller)<br/>bas-ws-01 (BAS workstation)"]
  class Z2 ctl
  Z3 -->|"C1: DNP3, EtherNet/IP, HTTP, Modbus/TCP…"| Z1
  Z5 -->|"C2: Modbus/TCP"| Z1
  Z3 <-->|"C3: DNS, NTP, OPC"| Z4
  Z5 -->|"C4: RDP"| Z3
  Z3 -->|"C5: HTTPS"| Z6
  Z5 -->|"C6: MS-SQL"| Z4
  Z5 -->|"C7: HTTPS"| Z6
  classDef ext fill:#fdecea,stroke:#c62828,stroke-dasharray:5 4
  classDef it fill:#eceff1,stroke:#607d8b
  classDef ops fill:#e0f2f1,stroke:#00796b
  classDef sup fill:#e3f2fd,stroke:#1565c0
  classDef ctl fill:#e8f5e9,stroke:#2e7d32
  classDef una fill:#fafafa,stroke:#9e9e9e
  linkStyle 0,1,3,4,6 stroke:#d32f2f,stroke-width:2.5px,color:#d32f2f
```

## Findings

| ID | Severity | Finding | IEC 62443-3-3 | NCA OTCC | ATT&CK for ICS |
|---|---|---|---|---|---|
| F1 | high | **Control commands from an unexpected device**<br>A device that does not look like an HMI or engineering workstation sent commands that change a controller. | SR 2.1, SR 5.2 | 2-4-1-6, 2-4-1-14, 2-3-1-12 | T0855, T0836 |
| F2 | high | **Enterprise IT reaches Basic control directly**<br>Conduit C2 connects level 4 to level 1 without passing through the levels in between. | SR 5.1, SR 5.2 | 2-4-1-2, 2-4-1-9, 2-4-1-11 | T0886, T0855 |
| F3 | high | **Enterprise IT reaches Supervisory control directly**<br>Conduit C4 connects level 4 to level 2 without passing through the levels in between. | SR 5.1, SR 5.2 | 2-4-1-2, 2-4-1-9, 2-4-1-11 | T0886, T0855 |
| F4 | high | **OT zone talks to the internet (Supervisory control)**<br>Devices in Supervisory control exchanged traffic with public internet addresses over conduit C5. | SR 5.1, SR 5.2, SR 1.13 | 2-4-1-1, 2-3-1-13, 2-4-1-11, 2-11-1-10 | T0883, T0869 |
| F5 | high | **Remote access into OT from IT or the internet**<br>Interactive remote access (such as RDP, VNC or SSH) reaches OT devices from outside the OT zones. | SR 1.13, SR 5.2, SR 1.1 | 2-2-1-7, 2-4-1-9, 2-4-1-10, 2-11-1-6 | T0822, T0886 |
| F6 | medium | **Unencrypted management services on OT devices**<br>OT devices accept logins or file transfers over protocols that send passwords and data in clear text. | SR 4.1, SR 1.1, SR 7.7 | 2-6-1-1, 2-7-1, 2-3-1-4, 2-4-1-8 | T0842, T0859 |
| F7 | medium | **OPC UA used without security**<br>OPC UA sessions were opened with the security policy 'None', so messages are neither signed nor encrypted. | SR 3.1, SR 4.1 | 2-6-1-1, 2-7-1 | T0842, T0830 |
| F8 | info | **Logic changes, stops or restarts were seen**<br>Someone downloaded or uploaded control logic, or stopped or restarted a controller, during the capture. | SR 3.4, SR 2.8 | 2-11-1-5, 2-3-1-11 | T0843, T0845, T0858, T0816 |

## Assets

| ID | Name | IP | Vendor (MAC) | Suggested role | Confidence | Zone |
|---|---|---|---|---|---|---|
| A001 | LAPTOP-OPS07 | 10.0.50.23 | Hewlett Packard | Unrecognised industrial client | medium | Z5 Enterprise IT |
| A002 |  | 10.0.50.40 | VMware, Inc. | IT host | low | Z5 Enterprise IT |
| A003 | dc-01 | 172.16.30.5 | VMware, Inc. | Infrastructure server (DNS / NTP / directory) | medium | Z4 Site operations |
| A004 | hist-01 | 172.16.30.10 | VMware, Inc. | Historian / database server | medium | Z4 Site operations |
| A005 | plc-intake | 192.168.10.10 | Siemens AG | Controller (PLC / RTU / IED) | high | Z1 Basic control |
| A006 | plc-filter | 192.168.10.11 | TELEMECANIQUE ELECTRIQUE | Controller (PLC / RTU / IED) | high | Z1 Basic control |
| A007 | plc-pump | 192.168.10.12 | Rockwell Automation | Controller (PLC / RTU / IED) | high | Z1 Basic control |
| A008 | rio-filter | 192.168.10.20 | WAGO Kontakttechnik GmbH | Field device / remote I/O | high | Z1 Basic control |
| A009 | rtu-reservoir | 192.168.10.30 | PHOENIX CONTACT Electronics GmbH | Controller (PLC / RTU / IED) | high | Z1 Basic control |
| A010 | hmi-01 | 192.168.20.11 | Dell Inc. | HMI / SCADA server | high | Z3 Supervisory control |
| A011 | hmi-02 | 192.168.20.12 | Dell Inc. | HMI / SCADA server | high | Z3 Supervisory control |
| A012 | ews-01 | 192.168.20.50 | Intel Corporate | Engineering workstation | high | Z3 Supervisory control |
| A013 | bas-ctrl-01 | 192.168.40.5 | DELTA CONTROLS, INC. | Building automation controller | high | Z2 Building automation |
| A014 | bas-ws-01 | 192.168.40.6 | Hewlett Packard | Building automation workstation | medium | Z2 Building automation |
| A015 |  | 203.0.113.10 |  | External / internet host | high | Z6 External / internet |
| A016 |  | 203.0.113.80 |  | External / internet host | high | Z6 External / internet |
| A017 |  |  | Cisco Systems, Inc | Router / gateway | medium |  |
| A018 | et200sp-intake |  | Siemens AG | Field device / remote I/O | medium | Z1 Basic control |
| A019 | sw-core-01 |  | Hirschmann Automation and Control GmbH | Network device | medium | Z1 Basic control |

## Conduits

| Conduit | Between | Who starts | Protocols |
|---|---|---|---|
| C1 | Z1 Basic control ↔ Z3 Supervisory control | Z3 -> Z1 | S7comm tcp/102, Modbus/TCP tcp/502, EtherNet/IP tcp/44818, DNP3 tcp/20000, EtherNet/IP udp/44818, Telnet tcp/23, HTTP tcp/80 |
| C2 | Z1 Basic control ↔ Z5 Enterprise IT | Z5 -> Z1 | Modbus/TCP tcp/502 |
| C3 | Z3 Supervisory control ↔ Z4 Site operations | Z3 -> Z4, Z4 -> Z3 | NTP udp/123, DNS udp/53, OPC UA tcp/4840 |
| C4 | Z3 Supervisory control ↔ Z5 Enterprise IT | Z5 -> Z3 | RDP tcp/3389 |
| C5 | Z3 Supervisory control ↔ Z6 External / internet | Z3 -> Z6 | HTTPS tcp/443 |
| C6 | Z4 Site operations ↔ Z5 Enterprise IT | Z5 -> Z4 | MS-SQL tcp/1433 |
| C7 | Z5 Enterprise IT ↔ Z6 External / internet | Z5 -> Z6 | HTTPS tcp/443 |
