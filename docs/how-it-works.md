# How pcap2inventory works

pcap2inventory reads a capture once, from start to end, and keeps only totals per device and per conversation. It
never sends a packet.

```
capture file -> frames -> headers (Ethernet, VLAN, IPv4/IPv6, TCP/UDP)
             -> protocol recognition (port registry + payload decoders)
             -> assets and conversations
             -> suggested roles -> draft zones and conduits -> findings
             -> HTML, Excel, CSV, JSON, Markdown
```

## 1. Reading the capture

`pcapread.py` reads classic pcap (both byte orders, micro- and nanosecond timestamps) and pcapng (multiple sections
and interfaces), optionally gzip-compressed. Link types: Ethernet (with 802.1Q/QinQ tags), Linux cooked (SLL and SLL2)
and raw IP. A truncated last packet is skipped, as Wireshark does.

## 2. Recognising protocols

Each TCP/UDP packet is matched against a registry of about 50 OT and IT protocols by port
([`protocols/registry.py`](../pcap2inventory/protocols/registry.py)). For the industrial protocols the payload is then
decoded to confirm the protocol and to classify the **operation**:

| Protocol | Confirmed by | Operations recognised | Identity learnt |
|---|---|---|---|
| Modbus/TCP | MBAP header | read, write (FC 5, 6, 15, 16, 22, 23), diagnostics, restart, Schneider UMAS (FC 90) | vendor, product, firmware (FC 43/14) |
| S7comm | TPKT + COTP + 0x32 | read/write variable, download/upload blocks, PLC stop, PLC control, SZL read | |
| S7comm-plus | TPKT + COTP + 0x72 | protocol only (integrity-protected) | |
| DNP3 | 0x0564 link header | read, write, select/operate, direct operate, cold/warm restart, start/stop application, file operations | DNP3 addresses |
| EtherNet/IP + CIP | encapsulation header | ListIdentity, RegisterSession, Get/Set attribute, Read/Write Tag, Reset, Forward Open | vendor, device type, product name, firmware, serial (ListIdentity) |
| BACnet/IP | BVLC + NPDU | Who-Is, I-Am, Read/WriteProperty(Multiple), ReinitializeDevice, DeviceCommunicationControl, file transfer | device instance, vendor ID (I-Am) |
| OPC UA | message header | Read, Write, Call, Browse, subscriptions, session setup | endpoint URL, security policy None |
| IEC 60870-5-104 | APCI start byte | commands (types 45-64), interrogation, clock sync, reset process | |
| PROFINET | EtherType 0x8892 | DCP identify, cyclic real-time data | station name (DCP) |
| IEC 61850 GOOSE / SV | EtherType | presence | |
| LLDP, DNS, DHCP | payload | | switch names, host names |

Everything else is recognised by port only, and the report says so.

## 3. Assets and conversations

- An **asset** is an IP address, or a MAC address for devices that only speak Layer 2 (PROFINET I/O, GOOSE, LLDP).
- A **conversation** is client, server, protocol and server port. The client is whoever sent the TCP SYN; without a
  SYN, the side on the well-known port is the server; for symmetric ports (NTP, BACnet) it is the first speaker.
- **Only real services count.** A server is only credited with a service when it answered: a TCP SYN-ACK, data,
  or a UDP reply. A SYN met by a reset, or a request nobody answered, is recorded as an *unanswered attempt*
  instead. Otherwise port scans and retries to switched-off devices would invent Telnet or FTP services.
  Addresses that never sent a packet and only received unanswered attempts are not listed as devices.
- **MAC addresses and routers.** When traffic crosses a router, the capture shows the router's MAC, not the host's.
  A MAC address that carries several IP addresses in different subnets is treated as a router, and is not given to
  those hosts. ARP is trusted first. Hosts only ever seen through a router are listed with a note.

## 4. Suggested roles

Rules run in this order. Each asset gets a role, a confidence (high, medium, low) and the evidence behind it.

| Role | Rule | Level |
|---|---|---|
| Router / gateway | its MAC carries traffic for several IPs in different subnets | - |
| External / internet host | address outside private, CGNAT and link-local ranges | - |
| Controller (PLC / RTU / IED) | answers an industrial protocol (Modbus, S7, DNP3, EtherNet/IP, IEC 104, ...) | 1 |
| Field device / remote I/O | answers an industrial protocol only to other controllers, reports itself as I/O or a drive, or is a Layer-2-only PROFINET device | 0 |
| Building automation controller / workstation | answers BACnet / sends BACnet requests | 1 / 2 |
| Engineering workstation | sends program, stop/start or restart commands, or uses an engineering-only protocol | 2 |
| Unrecognised industrial client | sends industrial write commands but hardly polls (not HMI-like) | - |
| HMI / SCADA server | polls controllers over an industrial protocol | 2 |
| OPC UA / data server | serves OPC UA and nothing industrial | 3 |
| Historian / database server | collects over OPC UA or serves a database | 3 |
| Infrastructure server | serves DNS, NTP, LDAP, Kerberos or DHCP | 3 |
| Network device | sends LLDP, or offers only management services and has a network vendor's MAC | - |
| IT host | only general IT protocols | 4 |
| Unknown | not enough traffic | - |

Confidence is **high** when the payload confirmed the protocol and there is supporting evidence (several peers or a
device identity), **medium** when the payload confirmed it, and **low** when only a port number matched.

## 5. Draft zones and conduits

This follows the usual first pass of an IEC 62443-3-2 zone and conduit design:

1. Group assets by function using their Purdue level: *Basic control* (0-1), *Building automation*, *Supervisory
   control* (2), *Site operations* (3), *Enterprise IT* (4) and *External*.
2. If one function lives in several /24 subnets, split it into one zone per subnet (*Basic control A*, *B*, ...).
3. Unknown devices and network equipment join the most common zone of their subnet (Layer-2 devices use their VLAN).
4. Every conversation between two zones becomes part of a **conduit**, with its protocols, ports, direction and the
   kinds of operations seen.

The zones are a draft. A real design decides zones from risk, consequence and ownership, and sets a target security
level (SL-T) for each. The Excel workbook leaves a column for that.

## 6. Findings

| Finding | Severity | IEC 62443-3-3 |
|---|---|---|
| Control commands from an unexpected device | high | SR 2.1, SR 5.2 |
| OT zone talks to the internet | high | SR 5.1, SR 5.2, SR 1.13 |
| A higher zone reaches a control zone directly, skipping levels | high (from level 4) / medium | SR 5.1, SR 5.2 |
| Remote access into OT from IT or the internet | high | SR 1.13, SR 5.2, SR 1.1 |
| Unencrypted management services on OT devices | medium | SR 4.1, SR 1.1, SR 7.7 |
| OPC UA used without security | medium | SR 3.1, SR 4.1 |
| Different zones share one subnet | high / medium | SR 5.1 |
| Logic changes, stops or restarts were seen | info | SR 3.4, SR 2.8 |
| Possible network scanning (10+ unanswered attempts from one device) | medium | SR 6.2, SR 5.1 |
| Devices to verify on site | info | SR 7.8 |

Every finding also lists **related NCA OTCC-1:2022 controls** (chosen by this project from the control topics; the
NCA does not publish this mapping, and the Arabic OTCC text is binding) and the **MITRE ATT&CK for ICS** techniques
that the weakness allows or that the traffic shows. Control titles come from the sibling project
[otcc-mapping](https://github.com/abbashuss95/otcc-mapping).

A device whose MAC belongs to a hobby-board maker (Raspberry Pi, Espressif, Arduino) or is randomised gets *low*
confidence and a note, because such hardware is unusual in a plant.

## 7. Comparing two captures

`--baseline earlier-report/` compares the new analysis with an earlier `inventory.json` and lists:

- **New devices** (by IP address, or MAC for Layer-2 devices)
- **Role changed** and **MAC address changed** (a replaced device, or another device on the same IP)
- **New connections** (client, server, protocol, port)
- **Not seen any more** (removed, switched off, or just quiet)

The list appears in the HTML report, `report.md`, a *Changes* sheet in Excel and `changes.csv`.

## Limits

- Quiet devices are missed. Capture for a full shift, including start-up and maintenance, to see more.
- Encrypted traffic shows who talks, not what is said.
- One computer can be both an HMI and an engineering workstation; the role shows what it did in the capture.
- Port-only matches can be wrong when a vendor uses a protocol's port for something else.

## Compared with GRASSMARLIN and ICSPcapViz

Both inspired this project. GRASSMARLIN (NSA) is a Java desktop application that draws a logical and physical map
from captures; it is no longer maintained. ICSPcapViz loads captures into Neo4j to explore them as a graph.
pcap2inventory is a small Python package with no database and no GUI to install, and it adds what assessors usually
build by hand next: an Excel asset register, a zones-and-conduits draft, and findings tied to IEC 62443.
