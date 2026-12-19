"""Recognise protocols in a decoded packet and pull out what matters for an inventory.

Each industrial decoder reports an *operation* in plain categories:

  read        monitoring or polling values
  write       changing values, setpoints or outputs
  program     downloading/uploading logic, firmware or files
  control     stop, start, restart or reset a device
  diagnostic  diagnostics and status
  identify    device identification (vendor, model, firmware)
  session     connection setup and housekeeping
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from ..decode import (
    ETH_ARP,
    ETH_ETHERCAT,
    ETH_GOOSE,
    ETH_LLDP,
    ETH_PROFINET,
    ETH_SV,
    Packet,
)
from .registry import PROTOCOLS, lookup_port


@dataclass
class Hit:
    protocol: str
    transport: str | None = None  # tcp / udp / None for layer 2
    server_port: int | None = None
    server_is_dst: bool | None = None  # True: dst is the server; None: unknown
    op: str | None = None
    detail: str | None = None
    method: str = "port"  # how it was recognised: payload, port or ethertype
    identity: dict = field(default_factory=dict)  # facts about one endpoint
    identity_of: str | None = None  # "src" or "dst"


# --------------------------------------------------------------------------- entry point


def classify(pkt: Packet) -> Hit | None:
    if pkt.ethertype is not None and pkt.src_ip is None:
        return _classify_l2(pkt)
    transport = pkt.transport
    if transport is None or pkt.sport is None or pkt.dport is None:
        return None

    dinfo = lookup_port(transport, pkt.dport)
    sinfo = lookup_port(transport, pkt.sport)
    if dinfo and sinfo and dinfo is not sinfo:
        # both ends on known ports (e.g. 502 -> 47808?): prefer industrial, then the lower port
        if (sinfo.category in ("industrial", "building")) and dinfo.category not in ("industrial", "building") or pkt.sport < pkt.dport and dinfo.category not in ("industrial", "building"):
            dinfo = None
        else:
            sinfo = None
    if dinfo:
        info, server_port, server_is_dst = dinfo, pkt.dport, True
    elif sinfo:
        info, server_port, server_is_dst = sinfo, pkt.sport, False
    else:
        return None
    if pkt.sport == pkt.dport:
        server_is_dst = None  # symmetric (BACnet 47808<->47808, NTP 123<->123)

    hit = Hit(info.name, transport, server_port, server_is_dst)
    decoder = _DECODERS.get(info.name)
    if decoder and pkt.payload:
        decoder(pkt, hit)
    return hit


# --------------------------------------------------------------------------- Modbus/TCP

MODBUS_FC = {
    1: ("read", "Read Coils"),
    2: ("read", "Read Discrete Inputs"),
    3: ("read", "Read Holding Registers"),
    4: ("read", "Read Input Registers"),
    5: ("write", "Write Single Coil"),
    6: ("write", "Write Single Register"),
    7: ("diagnostic", "Read Exception Status"),
    8: ("diagnostic", "Diagnostics"),
    11: ("diagnostic", "Get Comm Event Counter"),
    12: ("diagnostic", "Get Comm Event Log"),
    15: ("write", "Write Multiple Coils"),
    16: ("write", "Write Multiple Registers"),
    17: ("identify", "Report Server ID"),
    20: ("read", "Read File Record"),
    21: ("write", "Write File Record"),
    22: ("write", "Mask Write Register"),
    23: ("write", "Read/Write Multiple Registers"),
    24: ("read", "Read FIFO Queue"),
    43: ("identify", "Read Device Identification"),
    90: ("program", "UMAS (Schneider engineering)"),
}
MODBUS_DEVID_OBJECTS = {0: "vendor", 1: "product_code", 2: "firmware", 3: "vendor_url", 4: "product", 5: "model"}


def _modbus(pkt: Packet, hit: Hit) -> None:
    p = pkt.payload
    if len(p) < 8 or p[2:4] != b"\x00\x00":
        return
    length = struct.unpack("!H", p[4:6])[0]
    if length < 2 or length > 260:
        return
    hit.method = "payload"
    fc = p[7]
    is_request = hit.server_is_dst is True
    exception = bool(fc & 0x80)
    op, name = MODBUS_FC.get(fc & 0x7F, ("diagnostic", f"Function {fc & 0x7F}"))
    if (fc & 0x7F) == 8 and len(p) >= 10 and struct.unpack("!H", p[8:10])[0] in (1, 4):
        op, name = "control", "Diagnostics: restart/force listen-only"
    if is_request:
        hit.op, hit.detail = op, f"FC{fc} {name}"
    else:
        hit.op = None  # responses repeat the request's operation; count requests only
        hit.detail = f"FC{fc & 0x7F} exception" if exception else None
    # Read Device Identification response: vendor, product, firmware
    if not is_request and fc == 43 and len(p) > 14 and p[8] == 0x0E:
        n = p[13]
        i = 14
        ident = {}
        for _ in range(n):
            if i + 2 > len(p):
                break
            oid, olen = p[i], p[i + 1]
            val = p[i + 2 : i + 2 + olen].decode("latin-1", "replace").strip()
            if oid in MODBUS_DEVID_OBJECTS and val:
                ident[MODBUS_DEVID_OBJECTS[oid]] = val
            i += 2 + olen
        if ident:
            ident["source"] = "Modbus device identification"
            hit.identity, hit.identity_of = ident, "src"
    if is_request:
        hit.identity, hit.identity_of = {"modbus_unit_id": p[6]}, "dst"


# --------------------------------------------------------------------------- S7comm

S7_FUNCTIONS = {
    0x00: ("diagnostic", "CPU services"),
    0xF0: ("session", "Setup communication"),
    0x04: ("read", "Read variable"),
    0x05: ("write", "Write variable"),
    0x1A: ("program", "Request download"),
    0x1B: ("program", "Download block"),
    0x1C: ("program", "Download ended"),
    0x1D: ("program", "Start upload"),
    0x1E: ("program", "Upload"),
    0x1F: ("program", "End upload"),
    0x28: ("control", "PLC control (start / PI service)"),
    0x29: ("control", "PLC stop"),
}
S7_USERDATA_GROUPS = {
    1: ("diagnostic", "Programmer commands"),
    2: ("read", "Cyclic data"),
    3: ("program", "Block functions"),
    4: ("identify", "CPU functions (SZL read)"),
    5: ("diagnostic", "Security"),
    7: ("diagnostic", "Time functions"),
}


def _s7(pkt: Packet, hit: Hit) -> None:
    p = pkt.payload
    if len(p) < 7 or p[0] != 0x03 or p[1] != 0x00:
        return
    cotp_len = p[4]
    cotp_type = p[5] & 0xF0
    hit.method = "payload"
    if cotp_type in (0xE0, 0xD0):  # connection request / confirm
        hit.protocol, hit.op, hit.detail = "ISO-TSAP", "session", "COTP connect"
        return
    s7 = 5 + cotp_len
    if cotp_type != 0xF0 or len(p) <= s7:
        hit.protocol = "ISO-TSAP"
        return
    pid = p[s7]
    if pid == 0x72:
        hit.protocol, hit.op, hit.detail = "S7comm-plus", None, "S7comm-plus"
        return
    if pid != 0x32:
        hit.protocol, hit.detail = "ISO-TSAP", "ISO transport (possibly IEC 61850 MMS)"
        return
    hit.protocol = "S7comm"
    rosctr = p[s7 + 1]
    if rosctr == 1:  # job request
        fc = p[s7 + 10] if len(p) > s7 + 10 else None
        op, name = S7_FUNCTIONS.get(fc, ("diagnostic", f"Function 0x{fc:02x}" if fc is not None else "Job"))
        hit.op, hit.detail = op, name
        if fc == 0x28 and len(p) > s7 + 10:
            body = p[s7 + 10 :]
            if b"P_PROGRAM" in body:
                hit.detail = "PLC control: start (P_PROGRAM)"
            elif b"_INSE" in body or b"_DELE" in body:
                hit.op, hit.detail = "program", "PLC control: insert/delete block"
        if hit.server_is_dst is None:
            hit.server_is_dst = True
    elif rosctr == 7 and len(p) > s7 + 10 + 5:  # userdata
        tg = p[s7 + 10 + 5]
        if tg >> 4 == 4:  # request
            hit.op, hit.detail = S7_USERDATA_GROUPS.get(tg & 0x0F, ("diagnostic", "Userdata"))
    else:
        hit.op = None


# --------------------------------------------------------------------------- DNP3

DNP3_FC = {
    0: ("session", "Confirm"),
    1: ("read", "Read"),
    2: ("write", "Write"),
    3: ("write", "Select"),
    4: ("write", "Operate"),
    5: ("write", "Direct Operate"),
    6: ("write", "Direct Operate (no ack)"),
    7: ("control", "Immediate Freeze"),
    9: ("control", "Freeze and Clear"),
    13: ("control", "Cold Restart"),
    14: ("control", "Warm Restart"),
    15: ("program", "Initialize Data"),
    16: ("program", "Initialize Application"),
    17: ("control", "Start Application"),
    18: ("control", "Stop Application"),
    20: ("diagnostic", "Enable Unsolicited"),
    21: ("control", "Disable Unsolicited"),
    23: ("diagnostic", "Delay Measurement"),
    24: ("session", "Record Current Time"),
    25: ("program", "Open File"),
    26: ("program", "Close File"),
    27: ("program", "Delete File"),
    28: ("program", "Get File Info"),
    29: ("program", "Authenticate File"),
    30: ("program", "Abort File"),
}


def _dnp3(pkt: Packet, hit: Hit) -> None:
    p = pkt.payload
    if len(p) < 10 or p[0:2] != b"\x05\x64":
        return
    hit.method = "payload"
    ctrl = p[3]
    dst, src = struct.unpack("<HH", p[4:8])
    prm = bool(ctrl & 0x40)
    if len(p) >= 13 and prm:
        fc = p[12]
        if fc < 128:
            hit.op, hit.detail = DNP3_FC.get(fc, ("diagnostic", f"Function {fc}"))
            hit.identity, hit.identity_of = {"dnp3_address": dst}, "dst"
            if hit.server_is_dst is None:
                hit.server_is_dst = True
            return
        if fc in (129, 130):
            hit.detail = "Unsolicited response" if fc == 130 else None
            hit.identity, hit.identity_of = {"dnp3_address": src}, "src"
    hit.op = None


# --------------------------------------------------------------------------- EtherNet/IP and CIP

ENIP_COMMANDS = {
    0x0004: ("identify", "ListServices"),
    0x0063: ("identify", "ListIdentity"),
    0x0064: ("identify", "ListInterfaces"),
    0x0065: ("session", "RegisterSession"),
    0x0066: ("session", "UnRegisterSession"),
}
CIP_SERVICES = {
    0x01: ("read", "Get_Attributes_All"),
    0x05: ("control", "Reset"),
    0x06: ("control", "Start"),
    0x07: ("control", "Stop"),
    0x0E: ("read", "Get_Attribute_Single"),
    0x10: ("write", "Set_Attribute_Single"),
    0x4C: ("read", "Read Tag"),
    0x4D: ("write", "Write Tag"),
    0x4E: ("write", "Read-Modify-Write Tag"),
    0x52: ("read", "Read Tag Fragmented / Unconnected Send"),
    0x53: ("write", "Write Tag Fragmented"),
    0x54: ("session", "Forward Open"),
    0x4E | 0x80: ("session", "Forward Close"),
}
CIP_DEVICE_TYPES = {
    0x00: "Generic device",
    0x02: "AC drive",
    0x07: "General purpose discrete I/O",
    0x0C: "Communications adapter",
    0x0E: "Programmable logic controller",
    0x18: "Human-machine interface",
    0x2B: "Generic device (keyable)",
}
CIP_VENDORS = {1: "Rockwell Automation/Allen-Bradley"}


def _enip(pkt: Packet, hit: Hit) -> None:
    p = pkt.payload
    if len(p) < 24:
        return
    cmd, length = struct.unpack("<HH", p[0:4])
    if cmd not in ENIP_COMMANDS and cmd not in (0x006F, 0x0070) or length > len(p) - 24 + 4:
        return
    hit.method = "payload"
    is_request = hit.server_is_dst is True or (hit.server_is_dst is None and length == 0)
    if cmd in ENIP_COMMANDS:
        op, name = ENIP_COMMANDS[cmd]
        hit.op, hit.detail = (op, name) if is_request else (None, None)
        if cmd == 0x0063 and not is_request and length > 0:
            ident = _enip_list_identity(p[24 : 24 + length])
            if ident:
                hit.identity, hit.identity_of = ident, "src"
                if hit.server_is_dst is None:
                    hit.server_is_dst = False
        elif cmd == 0x0063 and is_request and hit.server_is_dst is None:
            hit.server_is_dst = True
        return
    # SendRRData / SendUnitData: walk the common packet format to the CIP service code
    body = p[24:]
    if len(body) < 8:
        return
    count = struct.unpack("<H", body[6:8])[0]
    i = 8
    for _ in range(count):
        if i + 4 > len(body):
            return
        itype, ilen = struct.unpack("<HH", body[i : i + 4])
        data = body[i + 4 : i + 4 + ilen]
        if itype in (0x00B2, 0x00B1) and data:
            if itype == 0x00B1:
                data = data[2:]  # connected data starts with a sequence count
            if not data:
                return
            svc = data[0]
            if svc & 0x80:  # response
                hit.op, hit.detail = None, None
                return
            hit.op, hit.detail = CIP_SERVICES.get(svc, ("diagnostic", f"CIP service 0x{svc:02x}"))
            return
        i += 4 + ilen


def _enip_list_identity(b: bytes) -> dict:
    try:
        count = struct.unpack("<H", b[0:2])[0]
        if count < 1:
            return {}
        itype, _ilen = struct.unpack("<HH", b[2:6])
        if itype != 0x000C:
            return {}
        d = b[6:]
        vendor, dtype, pcode = struct.unpack("<HHH", d[18:24])
        rev_major, rev_minor = d[24], d[25]
        serial = struct.unpack("<I", d[28:32])[0]
        nlen = d[32]
        name = d[33 : 33 + nlen].decode("latin-1", "replace")
        return {
            "source": "EtherNet/IP ListIdentity",
            "vendor": CIP_VENDORS.get(vendor, f"CIP vendor ID {vendor}"),
            "device_type": CIP_DEVICE_TYPES.get(dtype, f"CIP device type {dtype}"),
            "product": name,
            "product_code": str(pcode),
            "firmware": f"{rev_major}.{rev_minor:03d}",
            "serial": f"0x{serial:08x}",
        }
    except (struct.error, IndexError):
        return {}


def _enip_io(pkt: Packet, hit: Hit) -> None:
    hit.op, hit.detail = "read", "Cyclic I/O data"


# --------------------------------------------------------------------------- BACnet/IP

BACNET_CONFIRMED = {
    5: ("read", "SubscribeCOV"),
    6: ("program", "AtomicReadFile"),
    7: ("program", "AtomicWriteFile"),
    8: ("write", "AddListElement"),
    9: ("write", "RemoveListElement"),
    10: ("write", "CreateObject"),
    11: ("write", "DeleteObject"),
    12: ("read", "ReadProperty"),
    14: ("read", "ReadPropertyMultiple"),
    15: ("write", "WriteProperty"),
    16: ("write", "WritePropertyMultiple"),
    17: ("control", "DeviceCommunicationControl"),
    20: ("control", "ReinitializeDevice"),
}
BACNET_UNCONFIRMED = {
    0: ("identify", "I-Am"),
    1: ("identify", "I-Have"),
    2: ("read", "UnconfirmedCOVNotification"),
    6: ("session", "TimeSynchronization"),
    7: ("identify", "Who-Has"),
    8: ("identify", "Who-Is"),
    9: ("session", "UTCTimeSynchronization"),
}


def _bacnet(pkt: Packet, hit: Hit) -> None:
    p = pkt.payload
    if len(p) < 6 or p[0] != 0x81:
        return
    hit.method = "payload"
    func = p[1]
    off = 4
    if func == 0x04:
        off = 10  # Forwarded-NPDU carries the original address
    elif func not in (0x0A, 0x0B):
        hit.op, hit.detail = "session", "BVLC control"
        return
    npdu = p[off:]
    if len(npdu) < 2 or npdu[0] != 0x01:
        return
    ctrl = npdu[1]
    i = 2
    if ctrl & 0x20:  # destination specifier
        dlen = npdu[i + 2]
        i += 3 + dlen
    if ctrl & 0x08:  # source specifier
        slen = npdu[i + 2]
        i += 3 + slen
    if ctrl & 0x20:
        i += 1  # hop count
    if ctrl & 0x80:
        hit.op, hit.detail = "session", "Network layer message"
        return
    apdu = npdu[i:]
    if not apdu:
        return
    ptype = apdu[0] >> 4
    if ptype == 0 and len(apdu) >= 4:
        svc_idx = 5 if apdu[0] & 0x08 else 3
        if len(apdu) > svc_idx:
            hit.op, hit.detail = BACNET_CONFIRMED.get(apdu[svc_idx], ("diagnostic", f"Confirmed service {apdu[svc_idx]}"))
            hit.server_is_dst = True
    elif ptype == 1 and len(apdu) >= 2:
        svc = apdu[1]
        op, name = BACNET_UNCONFIRMED.get(svc, ("diagnostic", f"Unconfirmed service {svc}"))
        hit.op, hit.detail = (None if svc == 0 else op), name
        if svc == 0:  # I-Am: the sender is a BACnet device
            hit.server_is_dst = False
            ident = _bacnet_iam(apdu[2:])
            if ident:
                hit.identity, hit.identity_of = ident, "src"
        elif svc in (8, 7):
            hit.server_is_dst = True
    elif ptype in (2, 3, 5, 6, 7):
        hit.op = None
        hit.server_is_dst = False


def _bacnet_iam(b: bytes) -> dict:
    try:
        if b[0] != 0xC4:
            return {}
        oid = struct.unpack("!I", b[1:5])[0]
        instance = oid & 0x3FFFFF
        i = 5
        # max APDU (unsigned, tag 2) then segmentation (enum, tag 9) then vendor id (unsigned, tag 2)
        for _ in range(2):
            ln = b[i] & 0x07
            i += 1 + ln
        ln = b[i] & 0x07
        vendor = int.from_bytes(b[i + 1 : i + 1 + ln], "big")
        return {"source": "BACnet I-Am", "bacnet_device_instance": instance, "vendor": f"BACnet vendor ID {vendor}"}
    except IndexError:
        return {}


# --------------------------------------------------------------------------- OPC UA

OPCUA_SERVICES = {
    428: ("identify", "GetEndpoints"),
    446: ("session", "OpenSecureChannel"),
    461: ("session", "CreateSession"),
    467: ("session", "ActivateSession"),
    527: ("read", "Browse"),
    631: ("read", "Read"),
    673: ("write", "Write"),
    712: ("write", "Call (method)"),
    751: ("read", "CreateMonitoredItems"),
    787: ("read", "CreateSubscription"),
    826: ("read", "Publish"),
}


def _opcua(pkt: Packet, hit: Hit) -> None:
    p = pkt.payload
    if len(p) < 8 or p[3:4] not in (b"F", b"C", b"A"):
        return
    mtype = p[0:3]
    if mtype not in (b"HEL", b"ACK", b"OPN", b"MSG", b"CLO", b"ERR", b"RHE"):
        return
    hit.method = "payload"
    is_request = hit.server_is_dst is True
    if mtype == b"HEL" and len(p) >= 32:
        hit.op, hit.detail = "session", "Hello"
        url = _ua_string(p, 28)
        if url:
            hit.identity, hit.identity_of = {"opcua_endpoint": url}, "dst"
    elif mtype == b"OPN" and len(p) >= 16:
        policy = _ua_string(p, 12) or ""
        short = policy.rsplit("#", 1)[-1] if policy else "unknown"
        if is_request:
            hit.op, hit.detail = "session", f"OpenSecureChannel (security policy {short})"
            if short == "None":
                hit.identity, hit.identity_of = {"opcua_security_none": True}, "dst"
    elif mtype == b"MSG" and is_request and len(p) >= 27:
        # header 8 + channel 4 + token 4 + seq 4 + request id 4, then the NodeId of the service
        enc = p[24]
        sid = None
        if enc == 0x01 and len(p) >= 28:
            sid = struct.unpack("<H", p[26:28])[0]
        elif enc == 0x00:
            sid = p[25]
        if sid is not None and sid in OPCUA_SERVICES:
            hit.op, hit.detail = OPCUA_SERVICES[sid]
        else:
            hit.op, hit.detail = None, "Encrypted or unrecognised message"
    else:
        hit.op = None


def _ua_string(p: bytes, off: int) -> str | None:
    if len(p) < off + 4:
        return None
    n = struct.unpack("<i", p[off : off + 4])[0]
    if n <= 0 or n > 4096:
        return None
    return p[off + 4 : off + 4 + n].decode("utf-8", "replace")


# --------------------------------------------------------------------------- IEC 60870-5-104


def _iec104(pkt: Packet, hit: Hit) -> None:
    p = pkt.payload
    if len(p) < 6 or p[0] != 0x68:
        return
    hit.method = "payload"
    if p[2] & 0x01 == 0 and len(p) >= 12:  # I-format with ASDU
        tid = p[6]
        if 45 <= tid <= 51 or 58 <= tid <= 64:
            hit.op, hit.detail = "write", f"Command (type {tid})"
        elif tid in (100, 101, 102):
            hit.op, hit.detail = "read", {100: "Interrogation", 101: "Counter interrogation", 102: "Read"}[tid]
        elif tid == 103:
            hit.op, hit.detail = "session", "Clock synchronisation"
        elif tid == 105:
            hit.op, hit.detail = "control", "Reset process"
        elif tid <= 44:
            hit.op, hit.detail = None, None  # monitoring data from the outstation
    else:
        hit.op = "session" if hit.server_is_dst else None


# --------------------------------------------------------------------------- IT protocols with useful payloads


def _dns(pkt: Packet, hit: Hit) -> None:
    """Collect A records from DNS responses: they name IP addresses."""
    p = pkt.payload
    if len(p) < 12 or not p[2] & 0x80:
        return
    qd, an = struct.unpack("!HH", p[4:8])
    try:
        i = 12
        for _ in range(qd):
            _, i = _dns_name(p, i)
            i += 4
        names = {}
        for _ in range(an):
            name, i = _dns_name(p, i)
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", p[i : i + 10])
            i += 10
            if rtype == 1 and rdlen == 4:
                names[".".join(str(x) for x in p[i : i + 4])] = name
            i += rdlen
        if names:
            hit.identity, hit.identity_of = {"dns_names": names}, "any"
    except (IndexError, struct.error, RecursionError):
        return


def _dns_name(p: bytes, i: int, depth: int = 0) -> tuple[str, int]:
    labels = []
    while True:
        n = p[i]
        if n == 0:
            return ".".join(labels), i + 1
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | p[i + 1]
            if depth > 10:
                raise RecursionError
            rest, _ = _dns_name(p, ptr, depth + 1)
            labels.append(rest)
            return ".".join(labels), i + 2
        labels.append(p[i + 1 : i + 1 + n].decode("latin-1", "replace"))
        i += 1 + n


def _dhcp(pkt: Packet, hit: Hit) -> None:
    p = pkt.payload
    if len(p) < 240 or p[236:240] != b"\x63\x82\x53\x63":
        return
    i = 240
    while i + 2 <= len(p) and p[i] != 255:
        if p[i] == 0:
            i += 1
            continue
        code, ln = p[i], p[i + 1]
        if code == 12:
            name = p[i + 2 : i + 2 + ln].decode("latin-1", "replace")
            hit.identity, hit.identity_of = {"hostname": name}, "client_mac"
            hit.server_is_dst = pkt.dport == 67
            return
        i += 2 + ln


def _snmp(pkt: Packet, hit: Hit) -> None:
    p = pkt.payload
    if len(p) > 6 and p[0] == 0x30 and p[2] == 0x02 and p[3] == 0x01:
        version = {0: "v1", 1: "v2c", 3: "v3"}.get(p[4], "?")
        hit.detail = f"SNMP {version}"
        hit.method = "payload"


def _telnet_like(pkt: Packet, hit: Hit) -> None:
    hit.op = "session" if hit.server_is_dst else None


_DECODERS = {
    "Modbus/TCP": _modbus,
    "S7comm": _s7,
    "DNP3": _dnp3,
    "EtherNet/IP": _enip,
    "EtherNet/IP I/O": _enip_io,
    "BACnet/IP": _bacnet,
    "OPC UA": _opcua,
    "IEC 60870-5-104": _iec104,
    "DNS": _dns,
    "DHCP": _dhcp,
    "SNMP": _snmp,
}


# --------------------------------------------------------------------------- layer 2


def _classify_l2(pkt: Packet) -> Hit | None:
    et, b = pkt.ethertype, pkt.l2_payload
    if et == ETH_ARP and len(b) >= 28:
        oper = struct.unpack("!H", b[6:8])[0]
        sha, spa = b[8:14], b[14:18]
        ip = ".".join(str(x) for x in spa)
        mac = ":".join(f"{x:02x}" for x in sha)
        hit = Hit("ARP", method="ethertype", op=None, detail="reply" if oper == 2 else "request")
        if ip != "0.0.0.0":
            hit.identity, hit.identity_of = {"arp_ip": ip, "arp_mac": mac}, "src"
        return hit
    if et == ETH_PROFINET:
        hit = Hit("PROFINET", method="ethertype")
        if len(b) >= 2:
            frame_id = struct.unpack("!H", b[0:2])[0]
            if frame_id in (0xFEFC, 0xFEFD, 0xFEFE, 0xFEFF):
                hit.op = "identify"
                hit.detail = "DCP " + {0xFEFE: "identify request", 0xFEFF: "identify response"}.get(frame_id, "get/set")
                if frame_id in (0xFEFF, 0xFEFD):
                    name = _pn_dcp_name(b)
                    if name:
                        hit.identity, hit.identity_of = {"profinet_name": name}, "src"
                if frame_id == 0xFEFE:
                    hit.op, hit.identity_of = "identify", None
            elif 0x8000 <= frame_id <= 0xFBFF:
                hit.op, hit.detail = "read", "Cyclic real-time data"
        return hit
    if et == ETH_GOOSE:
        return Hit("IEC 61850 GOOSE", method="ethertype", op=None, detail="GOOSE event")
    if et == ETH_SV:
        return Hit("IEC 61850 SV", method="ethertype", op=None, detail="Sampled values")
    if et == ETH_ETHERCAT:
        return Hit("EtherCAT", method="ethertype", op="read", detail="EtherCAT frame")
    if et == ETH_LLDP:
        hit = Hit("LLDP", method="ethertype")
        name = _lldp_sysname(b)
        if name:
            hit.identity, hit.identity_of = {"lldp_name": name}, "src"
        return hit
    return None


def _pn_dcp_name(b: bytes) -> str | None:
    # frame id(2) service id(1) type(1) xid(4) reserved/delay(2) data length(2) then blocks
    i = 12
    while i + 4 <= len(b):
        opt, sub, ln = b[i], b[i + 1], struct.unpack("!H", b[i + 2 : i + 4])[0]
        if opt == 2 and sub == 2 and ln > 2:
            return b[i + 6 : i + 4 + ln].decode("latin-1", "replace")
        i += 4 + ln + (ln & 1)
    return None


def _lldp_sysname(b: bytes) -> str | None:
    i = 0
    while i + 2 <= len(b):
        hdr = struct.unpack("!H", b[i : i + 2])[0]
        ttype, ln = hdr >> 9, hdr & 0x1FF
        if ttype == 0:
            return None
        if ttype == 5:
            return b[i + 2 : i + 2 + ln].decode("latin-1", "replace")
        i += 2 + ln
    return None


def protocol_info(name: str):
    return PROTOCOLS.get(name)
