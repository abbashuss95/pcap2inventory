"""Known protocols, the ports they use, and what they mean for an OT network.

`category` drives role inference and findings:
  industrial      control-system protocols (PLC, RTU, IED traffic)
  building        building automation
  remote_access   interactive remote control of a computer
  file_transfer   moving files (logic, firmware, backups)
  web             web servers and admin pages
  management      network and device management
  infrastructure  name, time and address services
  windows         Windows file sharing and RPC
  database        databases, often historians
  messaging       publish/subscribe brokers
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ProtocolInfo:
    name: str
    category: str
    ports: tuple[tuple[str, int], ...]
    cleartext: bool
    description: str


def _p(name, category, ports, cleartext, description):
    return ProtocolInfo(name, category, tuple(ports), cleartext, description)


T, U = "tcp", "udp"

PROTOCOLS: dict[str, ProtocolInfo] = {
    p.name: p
    for p in [
        # Industrial
        _p("Modbus/TCP", "industrial", [(T, 502)], True,
           "Simple, very common PLC protocol. Has no login or encryption: anyone who can reach port 502 can read and write."),
        _p("S7comm", "industrial", [(T, 102)], True,
           "Siemens S7 PLC protocol, used by HMIs to read values and by engineering software to download logic."),
        _p("S7comm-plus", "industrial", [(T, 102)], False,
           "Newer Siemens protocol used by TIA Portal and S7-1200/1500 PLCs, with integrity protection."),
        _p("ISO-TSAP", "industrial", [(T, 102)], True,
           "ISO transport on port 102, used by S7 PLCs and IEC 61850 MMS. Content not recognised further."),
        _p("DNP3", "industrial", [(T, 20000), (U, 20000)], True,
           "Utility SCADA protocol between a control centre (master) and RTUs or IEDs (outstations)."),
        _p("EtherNet/IP", "industrial", [(T, 44818), (U, 44818)], True,
           "CIP over Ethernet, used by Rockwell/Allen-Bradley and many others for configuration and messaging."),
        _p("EtherNet/IP I/O", "industrial", [(U, 2222)], True,
           "Cyclic real-time I/O data between a controller and its I/O, drives or adapters."),
        _p("BACnet/IP", "building", [(U, 47808)], True,
           "Building automation protocol for HVAC, lighting and access controllers."),
        _p("OPC UA", "industrial", [(T, 4840)], False,
           "Modern industrial data exchange, often between SCADA servers, historians and PLCs. Can be signed and encrypted."),
        _p("IEC 60870-5-104", "industrial", [(T, 2404)], True,
           "Power-grid telecontrol protocol between control centres and substations."),
        _p("IEC 61850 GOOSE", "industrial", [], True,
           "Fast Layer-2 event messages between protection relays (IEDs) in substations."),
        _p("IEC 61850 SV", "industrial", [], True, "Sampled values from merging units in substations."),
        _p("PROFINET", "industrial", [(U, 34964)], True,
           "Siemens/PI industrial Ethernet for real-time I/O and device discovery (DCP)."),
        _p("EtherCAT", "industrial", [], True, "Real-time Layer-2 fieldbus for motion and I/O."),
        _p("Omron FINS", "industrial", [(U, 9600), (T, 9600)], True, "Omron PLC protocol."),
        _p("MELSEC/SLMP", "industrial", [(T, 5007), (U, 5006)], True, "Mitsubishi PLC protocol."),
        _p("HART-IP", "industrial", [(T, 5094), (U, 5094)], True, "HART field-instrument data over IP."),
        _p("Niagara Fox", "building", [(T, 1911), (T, 4911)], True, "Tridium Niagara building/energy management."),
        _p("CODESYS", "industrial", [(T, 2455), (T, 1217), (T, 11740)], True,
           "CODESYS runtime used by many PLC brands for programming and online access."),
        _p("GE SRTP", "industrial", [(T, 18245), (T, 18246)], True, "GE Fanuc / Emerson PLC protocol."),
        _p("PCWorx", "industrial", [(T, 1962)], True, "Phoenix Contact PLC engineering protocol."),
        _p("ProConOS", "industrial", [(T, 20547)], True, "KW-Software PLC runtime protocol."),
        _p("MQTT", "messaging", [(T, 1883)], True, "Publish/subscribe messaging, common in IIoT gateways."),
        _p("MQTT over TLS", "messaging", [(T, 8883)], False, "Encrypted MQTT."),
        # Remote access
        _p("SSH", "remote_access", [(T, 22)], False, "Encrypted remote command line."),
        _p("Telnet", "remote_access", [(T, 23)], True, "Unencrypted remote command line. Passwords travel in clear text."),
        _p("RDP", "remote_access", [(T, 3389)], False, "Windows Remote Desktop."),
        _p("VNC", "remote_access", [(T, 5900), (T, 5901), (T, 5902)], True,
           "Remote screen sharing, often on HMIs. Often weakly protected."),
        _p("TeamViewer", "remote_access", [(T, 5938), (U, 5938)], False, "Vendor remote-support tool over the internet."),
        _p("WinRM", "remote_access", [(T, 5985), (T, 5986)], False, "Windows remote management."),
        # File transfer
        _p("FTP", "file_transfer", [(T, 21), (T, 20)], True, "Unencrypted file transfer, sometimes used for PLC logic and firmware."),
        _p("TFTP", "file_transfer", [(U, 69)], True, "Very simple file transfer without login, used for firmware and configs."),
        # Web
        _p("HTTP", "web", [(T, 80), (T, 8080), (T, 8000)], True, "Unencrypted web, for example a PLC or switch admin page."),
        _p("HTTPS", "web", [(T, 443), (T, 8443)], False, "Encrypted web."),
        # Management
        _p("SNMP", "management", [(U, 161), (U, 162)], True, "Network device monitoring. Versions 1 and 2c send the community string in clear."),
        _p("Syslog", "management", [(U, 514), (T, 514)], True, "Log forwarding."),
        _p("LLDP", "management", [], True, "Switches and devices announcing their name and port to neighbours."),
        # Infrastructure
        _p("DNS", "infrastructure", [(U, 53), (T, 53)], True, "Name resolution."),
        _p("DHCP", "infrastructure", [(U, 67), (U, 68)], True, "Automatic IP address assignment."),
        _p("NTP", "infrastructure", [(U, 123)], True, "Time synchronisation."),
        _p("ARP", "infrastructure", [], True, "Maps IP addresses to MAC addresses on the local network."),
        _p("Kerberos", "infrastructure", [(T, 88), (U, 88)], False, "Windows domain authentication."),
        _p("LDAP", "infrastructure", [(T, 389), (U, 389), (T, 636)], True, "Directory service (Active Directory)."),
        # Windows
        _p("SMB", "windows", [(T, 445), (T, 139)], False, "Windows file sharing."),
        _p("NetBIOS", "windows", [(U, 137), (U, 138)], True, "Legacy Windows name and browsing service."),
        _p("MS-RPC", "windows", [(T, 135)], False, "Windows remote procedure calls (also used by classic OPC DA)."),
        # Databases
        _p("MS-SQL", "database", [(T, 1433)], False, "Microsoft SQL Server, often behind historians."),
        _p("MySQL", "database", [(T, 3306)], False, "MySQL database."),
        _p("PostgreSQL", "database", [(T, 5432)], False, "PostgreSQL database."),
        _p("Oracle", "database", [(T, 1521)], False, "Oracle database."),
    ]
}

_PORT_INDEX: dict[tuple[str, int], ProtocolInfo] = {}
for _info in PROTOCOLS.values():
    for _key in _info.ports:
        # first registration wins (S7comm owns 102, Modbus owns 502, ...)
        _PORT_INDEX.setdefault(_key, _info)


def lookup_port(transport: str, port: int | None) -> ProtocolInfo | None:
    if port is None:
        return None
    return _PORT_INDEX.get((transport, port))


INDUSTRIAL_CATEGORIES = {"industrial", "building"}
