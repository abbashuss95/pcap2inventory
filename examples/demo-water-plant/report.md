# pcap2inventory report

> Roles, zones and conduits are suggestions from passive traffic analysis. Confirm them with people who know the site before using them in a design or an assessment.

**Capture:** demo-water-plant.pcap · 2026-01-15 08:00:00 UTC to 2026-01-15 08:09:59 UTC · 2075 packets

**Found:** 19 devices · 6 controllers and field devices · 6 suggested zones · 7 conduits · 5 high, 2 medium, 1 info findings

## Suggested zones and conduits

```mermaid
flowchart TB
  subgraph Z6["Z6 External / internet"]
    A015["203.0.113.10<br/>Internet"]
    A016["203.0.113.80<br/>Internet"]
  end
  subgraph Z5["Z5 Enterprise IT · L4"]
    A001["LAPTOP-OPS07<br/>Unrecognised client<br/>10.0.50.23"]
    A002["10.0.50.40<br/>IT host"]
  end
  subgraph Z4["Z4 Site operations · L3"]
    A003["dc-01<br/>Infra server<br/>172.16.30.5"]
    A004["hist-01<br/>Historian<br/>172.16.30.10"]
  end
  subgraph Z3["Z3 Supervisory control · L2"]
    A010["hmi-01<br/>HMI / SCADA<br/>192.168.20.11"]
    A011["hmi-02<br/>HMI / SCADA<br/>192.168.20.12"]
    A012["ews-01<br/>Engineering WS<br/>192.168.20.50"]
  end
  subgraph Z1["Z1 Basic control · L1"]
    A005["plc-intake<br/>Controller<br/>192.168.10.10"]
    A006["plc-filter<br/>Controller<br/>192.168.10.11"]
    A007["plc-pump<br/>Controller<br/>192.168.10.12"]
    A008["rio-filter<br/>I/O<br/>192.168.10.20"]
    A009["rtu-reservoir<br/>Controller<br/>192.168.10.30"]
    A018["et200sp-intake<br/>I/O"]
    A019["sw-core-01<br/>Network"]
  end
  subgraph Z2["Z2 Building automation · L1"]
    A013["bas-ctrl-01<br/>BAS controller<br/>192.168.40.5"]
    A014["bas-ws-01<br/>BAS workstation<br/>192.168.40.6"]
  end
  Z3 -->|"C1: DNP3, EtherNet/IP, HTTP, Modbus/TCP"| Z1
  Z5 -->|"C2: Modbus/TCP"| Z1
  Z3 <-->|"C3: DNS, NTP, OPC"| Z4
  Z5 -->|"C4: RDP"| Z3
  Z3 -->|"C5: HTTPS"| Z6
  Z5 -->|"C6: MS-SQL"| Z4
  Z5 -->|"C7: HTTPS"| Z6
```

## Findings

| ID | Severity | Finding | IEC 62443-3-3 |
|---|---|---|---|
| F1 | high | **Control commands from an unexpected device**<br>A device that does not look like an HMI or engineering workstation sent commands that change a controller. | SR 2.1, SR 5.2 |
| F2 | high | **Enterprise IT reaches Basic control directly**<br>Conduit C2 connects level 4 to level 1 without passing through the levels in between. | SR 5.1, SR 5.2 |
| F3 | high | **Enterprise IT reaches Supervisory control directly**<br>Conduit C4 connects level 4 to level 2 without passing through the levels in between. | SR 5.1, SR 5.2 |
| F4 | high | **OT zone talks to the internet (Supervisory control)**<br>Devices in Supervisory control exchanged traffic with public internet addresses over conduit C5. | SR 5.1, SR 5.2, SR 1.13 |
| F5 | high | **Remote access into OT from IT or the internet**<br>Interactive remote access (such as RDP, VNC or SSH) reaches OT devices from outside the OT zones. | SR 1.13, SR 5.2, SR 1.1 |
| F6 | medium | **Unencrypted management services on OT devices**<br>OT devices accept logins or file transfers over protocols that send passwords and data in clear text. | SR 4.1, SR 1.1, SR 7.7 |
| F7 | medium | **OPC UA used without security**<br>OPC UA sessions were opened with the security policy 'None', so messages are neither signed nor encrypted. | SR 3.1, SR 4.1 |
| F8 | info | **Logic changes, stops or restarts were seen**<br>Someone downloaded or uploaded control logic, or stopped or restarted a controller, during the capture. | SR 3.4, SR 2.8 |

## Assets

| ID | Name | IP | Vendor (MAC) | Suggested role | Confidence | Zone |
|---|---|---|---|---|---|---|
| A001 | LAPTOP-OPS07 | 10.0.50.23 | Hewlett Packard | Unrecognised industrial client | medium | Z5 Enterprise IT |
| A002 |  | 10.0.50.40 | VMware, Inc. | IT host | low | Z5 Enterprise IT |
| A003 | dc-01 | 172.16.30.5 | VMware, Inc. | Infrastructure server (DNS / NTP / directory) | medium | Z4 Site operations |
| A004 | hist-01 | 172.16.30.10 | VMware, Inc. | Historian / database server | medium | Z4 Site operations |
| A005 | plc-intake | 192.168.10.10 | Siemens AG, | Controller (PLC / RTU / IED) | high | Z1 Basic control |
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
| A018 | et200sp-intake |  | Siemens AG, | Field device / remote I/O | medium | Z1 Basic control |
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
