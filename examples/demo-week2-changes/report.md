# pcap2inventory report

> Roles, zones and conduits are suggestions from passive traffic analysis. Confirm them with people who know the site before using them in a design or an assessment.

**Capture:** demo-water-plant-week2.pcap · 2026-01-22 08:00:00 UTC to 2026-01-22 08:09:59 UTC · 2032 packets

**Found:** 16 devices · 6 controllers and field devices · 5 suggested zones · 3 conduits · 3 medium, 2 info findings

## Suggested zones and conduits

Boxes are suggested zones with their devices; arrows are conduits (who starts the connection points the arrow). Red arrows skip levels, reach the internet, or carry remote access or clear-text admin.

```mermaid
flowchart TB
  Z5["<b>Z5 Site operations</b> · L3<br/>dc-01 (Infra server)<br/>hist-01 (Historian)"]
  class Z5 ops
  Z3["<b>Z3 Supervisory control A</b> · L2<br/>192.168.10.77 (HMI / SCADA)"]
  class Z3 sup
  Z4["<b>Z4 Supervisory control B</b> · L2<br/>hmi-01 (HMI / SCADA)<br/>hmi-02 (HMI / SCADA)<br/>ews-01 (Engineering WS)"]
  class Z4 sup
  Z1["<b>Z1 Basic control</b> · L1<br/>plc-intake (Controller)<br/>plc-filter (Controller)<br/>plc-pump (Controller)<br/>rio-filter (I/O)<br/>rtu-reservoir (Controller)<br/>et200sp-intake (I/O)<br/>+1 more"]
  class Z1 ctl
  Z2["<b>Z2 Building automation</b> · L1<br/>bas-ctrl-01 (BAS controller)<br/>bas-ws-01 (BAS workstation)"]
  class Z2 ctl
  Z3 -->|"C1: Modbus/TCP"| Z1
  Z4 -->|"C2: DNP3, EtherNet/IP, HTTP, Modbus/TCP…"| Z1
  Z4 <-->|"C3: DNS, NTP, OPC"| Z5
  classDef ext fill:#fdecea,stroke:#c62828,stroke-dasharray:5 4
  classDef it fill:#eceff1,stroke:#607d8b
  classDef ops fill:#e0f2f1,stroke:#00796b
  classDef sup fill:#e3f2fd,stroke:#1565c0
  classDef ctl fill:#e8f5e9,stroke:#2e7d32
  classDef una fill:#fafafa,stroke:#9e9e9e
  linkStyle 1 stroke:#d32f2f,stroke-width:2.5px,color:#d32f2f
```

## Findings

| ID | Severity | Finding | IEC 62443-3-3 | NCA OTCC | ATT&CK for ICS |
|---|---|---|---|---|---|
| F1 | medium | **Unencrypted management services on OT devices**<br>OT devices accept logins or file transfers over protocols that send passwords and data in clear text. | SR 4.1, SR 1.1, SR 7.7 | 2-6-1-1, 2-7-1, 2-3-1-4, 2-4-1-8 | T0842, T0859 |
| F2 | medium | **OPC UA used without security**<br>OPC UA sessions were opened with the security policy 'None', so messages are neither signed nor encrypted. | SR 3.1, SR 4.1 | 2-6-1-1, 2-7-1 | T0842, T0830 |
| F3 | medium | **Different zones share one subnet (192.168.10.0/24)**<br>Devices suggested for Basic control, Supervisory control A are in the same subnet, so nothing filters traffic between them. | SR 5.1 | 2-4-1-1, 2-4-1-2, 2-4-1-16 | T0886 |
| F4 | info | **Logic changes, stops or restarts were seen**<br>Someone downloaded or uploaded control logic, or stopped or restarted a controller, during the capture. | SR 3.4, SR 2.8 | 2-11-1-5, 2-3-1-11 | T0843, T0845, T0858, T0816 |
| F5 | info | **Devices to verify on site**<br>Passive analysis could not identify these devices with confidence. | SR 7.8 | 2-1-1-1, 2-1-1-2, 2-1-1-4, 2-11-1-8 |  |

## Changes since the baseline

Compared with demo-water-plant.pcap (2026-01-15 08:00:00 UTC to 2026-01-15 08:09:59 UTC): 1 new device, 1 new connection, 4 not seen any more.

| Change | Item | Before | Now |
|---|---|---|---|
| New device | 192.168.10.77 |  | HMI / SCADA server (low), Raspberry Pi Foundation |
| New connection | 192.168.10.77 -> plc-filter (192.168.10.11) |  | Modbus/TCP port 502 |
| Not seen any more | 10.0.50.40 | IT host |  |
| Not seen any more | 203.0.113.10 | External / internet host |  |
| Not seen any more | 203.0.113.80 | External / internet host |  |
| Not seen any more | LAPTOP-OPS07 (10.0.50.23) | Unrecognised industrial client |  |

## Assets

| ID | Name | IP | Vendor (MAC) | Suggested role | Confidence | Zone |
|---|---|---|---|---|---|---|
| A001 | dc-01 | 172.16.30.5 | VMware, Inc. | Infrastructure server (DNS / NTP / directory) | medium | Z5 Site operations |
| A002 | hist-01 | 172.16.30.10 | VMware, Inc. | Historian / database server | medium | Z5 Site operations |
| A003 | plc-intake | 192.168.10.10 | Siemens AG | Controller (PLC / RTU / IED) | high | Z1 Basic control |
| A004 | plc-filter | 192.168.10.11 | TELEMECANIQUE ELECTRIQUE | Controller (PLC / RTU / IED) | high | Z1 Basic control |
| A005 | plc-pump | 192.168.10.12 | Rockwell Automation | Controller (PLC / RTU / IED) | high | Z1 Basic control |
| A006 | rio-filter | 192.168.10.20 | WAGO Kontakttechnik GmbH | Field device / remote I/O | high | Z1 Basic control |
| A007 | rtu-reservoir | 192.168.10.30 | PHOENIX CONTACT Electronics GmbH | Controller (PLC / RTU / IED) | high | Z1 Basic control |
| A008 |  | 192.168.10.77 | Raspberry Pi Foundation | HMI / SCADA server | low | Z3 Supervisory control A |
| A009 | hmi-01 | 192.168.20.11 | Dell Inc. | HMI / SCADA server | high | Z4 Supervisory control B |
| A010 | hmi-02 | 192.168.20.12 | Dell Inc. | HMI / SCADA server | high | Z4 Supervisory control B |
| A011 | ews-01 | 192.168.20.50 | Intel Corporate | Engineering workstation | high | Z4 Supervisory control B |
| A012 | bas-ctrl-01 | 192.168.40.5 | DELTA CONTROLS, INC. | Building automation controller | high | Z2 Building automation |
| A013 | bas-ws-01 | 192.168.40.6 | Hewlett Packard | Building automation workstation | medium | Z2 Building automation |
| A014 |  |  | Cisco Systems, Inc | Router / gateway | medium |  |
| A015 | et200sp-intake |  | Siemens AG | Field device / remote I/O | medium | Z1 Basic control |
| A016 | sw-core-01 |  | Hirschmann Automation and Control GmbH | Network device | medium | Z1 Basic control |

## Conduits

| Conduit | Between | Who starts | Protocols |
|---|---|---|---|
| C1 | Z1 Basic control ↔ Z3 Supervisory control A | Z3 -> Z1 | Modbus/TCP tcp/502 |
| C2 | Z1 Basic control ↔ Z4 Supervisory control B | Z4 -> Z1 | S7comm tcp/102, Modbus/TCP tcp/502, EtherNet/IP tcp/44818, DNP3 tcp/20000, EtherNet/IP udp/44818, Telnet tcp/23, HTTP tcp/80 |
| C3 | Z4 Supervisory control B ↔ Z5 Site operations | Z4 -> Z5, Z5 -> Z4 | NTP udp/123, DNS udp/53, OPC UA tcp/4840 |
