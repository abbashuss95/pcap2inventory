"""Generate the synthetic demo capture shipped in samples/.

The capture describes a small, fictional water treatment plant. Every name,
address and value is invented for teaching. Frames are built byte by byte from
the protocol specifications, independently of the pcap2inventory decoders, so
the capture can also serve as a test fixture.

    python scripts/make_samples.py            # writes samples/demo-water-plant.pcap
    python scripts/make_samples.py --pcapng   # also writes a pcapng copy (used by tests)

It also writes demo-water-plant-week2.pcap: the same plant one week later, after the laptop and the internet
access were removed and an unknown Raspberry Pi appeared. Use it to try `--baseline`.

The output is deterministic: running it twice gives identical files.
"""

from __future__ import annotations

import argparse
import random
import struct
from pathlib import Path

BASE_TS = 1768464000.0  # 2026-01-15 08:00:00 UTC
DURATION = 600  # seconds
POLL = 5  # seconds between polling cycles
ROUTER_MAC = "00:00:0c:12:34:56"  # one routed interface per VLAN, same MAC
DOMAIN = "plant.example"


# --------------------------------------------------------------------------- the plant

class Host:
    def __init__(self, name, ip, mac, vlan):
        self.name, self.ip, self.mac, self.vlan = name, ip, mac, vlan

    @property
    def gateway(self):
        return ".".join(self.ip.split(".")[:3]) + ".1"


H = {h.name: h for h in [
    # VLAN 10, basic control
    Host("plc-intake", "192.168.10.10", "00:1b:1b:4a:10:10", 10),     # Siemens
    Host("plc-filter", "192.168.10.11", "00:80:f4:0b:10:11", 10),     # Schneider (Telemecanique OUI)
    Host("plc-pump", "192.168.10.12", "00:00:bc:3e:10:12", 10),       # Rockwell
    Host("rio-filter", "192.168.10.20", "00:30:de:0a:10:20", 10),     # WAGO remote I/O
    Host("rtu-reservoir", "192.168.10.30", "00:a0:45:1e:10:30", 10),  # Phoenix Contact RTU
    # VLAN 20, supervisory
    Host("hmi-01", "192.168.20.11", "d4:be:d9:20:00:11", 20),
    Host("hmi-02", "192.168.20.12", "f8:b1:56:20:00:12", 20),
    Host("ews-01", "192.168.20.50", "00:1e:67:20:00:50", 20),
    # VLAN 30, site operations
    Host("dc-01", "172.16.30.5", "00:0c:29:30:00:05", 30),
    Host("hist-01", "172.16.30.10", "00:0c:29:30:00:10", 30),
    # VLAN 40, building automation
    Host("bas-ctrl-01", "192.168.40.5", "00:40:ae:40:00:05", 40),     # Delta Controls
    Host("bas-ws-01", "192.168.40.6", "00:01:e6:40:00:06", 40),
    # VLAN 50, enterprise IT
    Host("LAPTOP-OPS07", "10.0.50.23", "3c:52:82:50:00:23", 50),
    Host("fs-01", "10.0.50.40", "00:0c:29:50:00:40", 50),
    # Internet (documentation range)
    Host("vendor-portal", "203.0.113.80", ROUTER_MAC, 99),
    Host("web", "203.0.113.10", ROUTER_MAC, 99),
]}
ET200_MAC = "00:1b:1b:4a:10:40"  # PROFINET I/O device, no IP traffic
SWITCH_MAC = "00:80:63:00:00:01"  # Hirschmann switch sending LLDP


# --------------------------------------------------------------------------- frame builders

def mac_b(m: str) -> bytes:
    return bytes(int(x, 16) for x in m.split(":"))


def ip_b(a: str) -> bytes:
    return bytes(int(x) for x in a.split("."))


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ether(src_mac, dst_mac, ethertype, payload, vlan=None):
    hdr = mac_b(dst_mac) + mac_b(src_mac)
    if vlan is not None:
        hdr += struct.pack("!HH", 0x8100, vlan)
    return hdr + struct.pack("!H", ethertype) + payload


_ip_id = 0


def ipv4(src, dst, proto, payload, ttl=64):
    global _ip_id
    _ip_id = (_ip_id + 1) & 0xFFFF
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), _ip_id, 0x4000, ttl, proto, 0,
                      ip_b(src), ip_b(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = ip_b(src) + ip_b(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    c = csum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", c) + hdr[18:] + payload


def udp(src, dst, sport, dport, payload):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    pseudo = ip_b(src) + ip_b(dst) + struct.pack("!BBH", 0, 17, len(hdr) + len(payload))
    c = csum(pseudo + hdr + payload) or 0xFFFF
    return hdr[:6] + struct.pack("!H", c) + payload


# --------------------------------------------------------------------------- capture writer

class Capture:
    def __init__(self):
        self.frames: list[tuple[float, bytes]] = []
        self.rng = random.Random(62443)

    def add(self, ts, frame):
        self.frames.append((ts, frame))

    def l2_for(self, src: Host, dst: Host | None):
        """MACs and VLAN as seen by a SPAN port on the core switch (destination side)."""
        if dst is None:
            return src.mac, "ff:ff:ff:ff:ff:ff", src.vlan
        if src.vlan == dst.vlan:
            return src.mac, dst.mac, dst.vlan
        src_mac = ROUTER_MAC if dst.vlan != 99 else src.mac
        dst_mac = ROUTER_MAC if dst.vlan == 99 else dst.mac
        vlan = src.vlan if dst.vlan == 99 else dst.vlan
        return src_mac, dst_mac, vlan

    def ip_frame(self, ts, src: Host, dst: Host, proto, l4):
        smac, dmac, vlan = self.l2_for(src, dst)
        self.add(ts, ether(smac, dmac, 0x0800, ipv4(src.ip, dst.ip, proto, l4), vlan))

    def udp_send(self, ts, src: Host, dst: Host, sport, dport, payload):
        self.ip_frame(ts, src, dst, 17, udp(src.ip, dst.ip, sport, dport, payload))

    def udp_broadcast(self, ts, src: Host, bcast_ip, sport, dport, payload):
        l4 = udp(src.ip, bcast_ip, sport, dport, payload)
        self.add(ts, ether(src.mac, "ff:ff:ff:ff:ff:ff", 0x0800, ipv4(src.ip, bcast_ip, 17, l4), src.vlan))

    def write_pcap(self, path: Path):
        self.frames.sort(key=lambda f: f[0])
        with path.open("wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, frame in self.frames:
                sec = int(ts)
                usec = int(round((ts - sec) * 1e6))
                fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
                fh.write(frame)

    def write_pcapng(self, path: Path):
        self.frames.sort(key=lambda f: f[0])

        def block(btype, body):
            body += b"\0" * ((4 - len(body) % 4) % 4)
            n = 12 + len(body)
            return struct.pack("<II", btype, n) + body + struct.pack("<I", n)

        with path.open("wb") as fh:
            fh.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
            fh.write(block(0x00000001, struct.pack("<HHI", 1, 0, 65535)))
            for ts, frame in self.frames:
                t = int(round(ts * 1e6))
                body = struct.pack("<IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(frame), len(frame)) + frame
                fh.write(block(0x00000006, body))


class TcpSession:
    """A TCP connection with a handshake, request/response exchanges and a close."""

    def __init__(self, cap: Capture, client: Host, server: Host, dport: int, ts: float):
        self.cap, self.c, self.s, self.dport = cap, client, server, dport
        self.sport = cap.rng.randint(49152, 65000)
        self.cseq, self.sseq = cap.rng.randint(1, 2**31), cap.rng.randint(1, 2**31)
        self.ts = ts
        self._send(self.c, 0x02, b"", seq_only=True)
        self.sseq_start = self.sseq
        self._send(self.s, 0x12, b"", seq_only=True)
        self._send(self.c, 0x10, b"")

    def _send(self, who: Host, flags: int, data: bytes, seq_only=False):
        if who is self.c:
            seg = tcp(self.c.ip, self.s.ip, self.sport, self.dport, self.cseq, self.sseq if flags != 0x02 else 0, flags,
                      data)
            self.cap.ip_frame(self.ts, self.c, self.s, 6, seg)
            self.cseq = (self.cseq + len(data) + (1 if flags & 0x03 else 0)) & 0xFFFFFFFF
        else:
            seg = tcp(self.s.ip, self.c.ip, self.dport, self.sport, self.sseq, self.cseq, flags, data)
            self.cap.ip_frame(self.ts, self.s, self.c, 6, seg)
            self.sseq = (self.sseq + len(data) + (1 if flags & 0x03 else 0)) & 0xFFFFFFFF
        self.ts += 0.0004

    def exchange(self, ts: float, request: bytes, response: bytes | None):
        self.ts = max(self.ts, ts)
        self._send(self.c, 0x18, request)
        self.ts += 0.004
        if response is not None:
            self._send(self.s, 0x18, response)

    def close(self, ts: float):
        self.ts = max(self.ts, ts)
        self._send(self.c, 0x11, b"")
        self._send(self.s, 0x11, b"")
        self._send(self.c, 0x10, b"")


# --------------------------------------------------------------------------- protocol payloads

def modbus(tid, unit, pdu):
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def tpkt_cotp_dt(s7):
    body = b"\x02\xf0\x80" + s7
    return struct.pack("!BBH", 3, 0, 4 + len(body)) + body


def s7_job(pdu_ref, params, data=b""):
    return struct.pack("!BBHHHH", 0x32, 1, 0, pdu_ref, len(params), len(data)) + params + data


def s7_ack_data(pdu_ref, params, data=b""):
    return struct.pack("!BBHHHHBB", 0x32, 3, 0, pdu_ref, len(params), len(data), 0, 0) + params + data


def s7_userdata(pdu_ref, params, data=b""):
    return struct.pack("!BBHHHH", 0x32, 7, 0, pdu_ref, len(params), len(data)) + params + data


COTP_CR = bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102")
COTP_CC = bytes.fromhex("0300001611d00000000100c0010ac1020100c2020102")


def dnp3_crc(data: bytes) -> bytes:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return struct.pack("<H", ~crc & 0xFFFF)


def dnp3(ctrl, dst, src, user: bytes):
    hdr = struct.pack("<BBBBHH", 0x05, 0x64, 5 + len(user), ctrl, dst, src)
    out = hdr + dnp3_crc(hdr)
    for i in range(0, len(user), 16):
        chunk = user[i : i + 16]
        out += chunk + dnp3_crc(chunk)
    return out


def enip(cmd, session, data=b"", context=b"\0" * 8):
    return struct.pack("<HHII", cmd, len(data), session, 0) + context + struct.pack("<I", 0) + data


def cip_rr(cip: bytes):
    return struct.pack("<IHH", 0, 10, 2) + struct.pack("<HH", 0, 0) + struct.pack("<HH", 0xB2, len(cip)) + cip


def cip_tag_path(tag: str) -> bytes:
    t = tag.encode()
    seg = bytes([0x91, len(t)]) + t + (b"\0" if len(t) % 2 else b"")
    return bytes([len(seg) // 2]) + seg


def enip_identity_item():
    name = b"1756-L83E/B LOGIX5583E"
    sockaddr = struct.pack("!HH4s8s", 2, 44818, ip_b(H["plc-pump"].ip), b"\0" * 8)
    body = struct.pack("<H", 1) + sockaddr + struct.pack("<HHHBBHI", 1, 0x0E, 166, 33, 11, 0x3060, 0x60C1A2B3)
    body += bytes([len(name)]) + name + b"\x03"
    return struct.pack("<HHH", 1, 0x0C, len(body)) + body


def bacnet_iam():
    apdu = bytes([0x10, 0x00, 0xC4]) + struct.pack("!I", (8 << 22) | 4005) + bytes([0x22, 0x05, 0xC4, 0x91, 0x00,
                                                                                    0x21, 0x08])
    npdu = b"\x01\x00" + apdu
    return struct.pack("!BBH", 0x81, 0x0B, 4 + len(npdu)) + npdu


def bacnet(func, npdu_ctrl, apdu):
    npdu = bytes([0x01, npdu_ctrl]) + apdu
    return struct.pack("!BBH", 0x81, func, 4 + len(npdu)) + npdu


def ua_string(s: str) -> bytes:
    b = s.encode()
    return struct.pack("<i", len(b)) + b


def opcua(mtype: bytes, body: bytes) -> bytes:
    return mtype + b"F" + struct.pack("<I", 8 + len(body)) + body


def ua_msg(chan, token, seq, req, service_id, rest=b""):
    return opcua(b"MSG", struct.pack("<IIII", chan, token, seq, req) + b"\x01\x00" + struct.pack("<H", service_id) + rest)


def dns_response(qid, name, ip):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    hdr = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 3600, 4) + ip_b(ip)
    return hdr + q + struct.pack("!HH", 1, 1) + ans


def dns_query(qid, name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


def dhcp_request(mac, hostname):
    b = struct.pack("!BBBBIHH4s4s4s4s", 1, 1, 6, 0, 0x5A5A0001, 0, 0x8000, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                    b"\0" * 4)
    b += mac_b(mac) + b"\0" * 10 + b"\0" * 192 + b"\x63\x82\x53\x63"
    b += b"\x35\x01\x03" + bytes([12, len(hostname)]) + hostname.encode() + b"\xff"
    return b


def ntp_packet(mode):
    return bytes([0x20 | mode]) + b"\0" * 47


def arp(sender: Host, target_ip: str, vlan):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, mac_b(sender.mac), ip_b(sender.ip), b"\0" * 6,
                       ip_b(target_ip))
    return ether(sender.mac, "ff:ff:ff:ff:ff:ff", 0x0806, body, vlan)


def arp_reply(mac, ip, to: Host):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, mac_b(mac), ip_b(ip), mac_b(to.mac), ip_b(to.ip))
    return ether(mac, to.mac, 0x0806, body, to.vlan)


def lldp(mac, name, vlan):
    def tlv(t, v):
        return struct.pack("!H", (t << 9) | len(v)) + v
    body = tlv(1, b"\x04" + mac_b(mac)) + tlv(2, b"\x05Gi1/1") + tlv(3, struct.pack("!H", 120)) + tlv(5, name.encode())
    body += tlv(0, b"")
    return ether(mac, "01:80:c2:00:00:0e", 0x88CC, body, vlan)


def pn_dcp_identify_request(src_mac):
    body = struct.pack("!HBBIHH", 0xFEFE, 5, 0, 0x01020304, 1, 4) + b"\xff\xff\x00\x00"
    return ether(src_mac, "01:0e:cf:00:00:00", 0x8892, body, 10)


def pn_dcp_identify_response(src_mac, dst_mac, name):
    nb = name.encode()
    blk = struct.pack("!BBH", 2, 2, len(nb) + 2) + b"\0\0" + nb + (b"\0" if len(nb) % 2 else b"")
    vid = struct.pack("!BBH", 2, 3, 6) + b"\0\0" + struct.pack("!HH", 0x002A, 0x0313)
    data = blk + vid
    body = struct.pack("!HBBIHH", 0xFEFF, 5, 1, 0x01020304, 0, len(data)) + data
    return ether(src_mac, dst_mac, 0x8892, body, 10)


def pn_cyclic(src_mac, dst_mac, counter):
    body = struct.pack("!H", 0x8000) + b"\x80" * 40 + struct.pack("!HBB", counter & 0xFFFF, 0x35, 0x00)
    return ether(src_mac, dst_mac, 0x8892, body, 10)


# --------------------------------------------------------------------------- the scenario

def build(week2: bool = False) -> Capture:
    cap = Capture()
    rng = cap.rng
    t0 = BASE_TS + (7 * 86400 if week2 else 0)
    end = t0 + DURATION

    # every host announces itself with ARP for its gateway; the router answers
    for i, h in enumerate(H.values()):
        if h.vlan == 99:
            continue
        cap.add(t0 + 0.01 * i, arp(h, h.gateway, h.vlan))
        cap.add(t0 + 0.01 * i + 0.001, arp_reply(ROUTER_MAC, h.gateway, h))

    # LLDP from the core switch every 30 s
    for t in range(0, DURATION, 30):
        cap.add(t0 + t + 0.5, lldp(SWITCH_MAC, "sw-core-01", 10))

    # DHCP: the contractor laptop asks for an address and gives its name
    lap = H["LAPTOP-OPS07"]
    payload = dhcp_request(lap.mac, lap.name)
    l4 = udp("0.0.0.0", "255.255.255.255", 68, 67, payload)
    cap.add(t0 + 1.0, ether(lap.mac, "ff:ff:ff:ff:ff:ff", 0x0800, ipv4("0.0.0.0", "255.255.255.255", 17, l4), 50))

    # DNS: the engineering workstation resolves the plant's devices; NTP from dc-01
    dc = H["dc-01"]
    qid = 0x1000
    for i, h in enumerate(H.values()):
        if h.vlan in (50, 99):
            continue
        qid += 1
        name = f"{h.name}.{DOMAIN}"
        cap.udp_send(t0 + 2 + 0.05 * i, H["ews-01"], dc, 53000 + i, 53, dns_query(qid, name))
        cap.udp_send(t0 + 2 + 0.05 * i + 0.002, dc, H["ews-01"], 53, 53000 + i, dns_response(qid, name, h.ip))
    for h in (H["hmi-01"], H["hmi-02"], H["ews-01"], H["hist-01"]):
        for t in range(10, DURATION, 120):
            ts = t0 + t + rng.random()
            cap.udp_send(ts, h, dc, 123, 123, ntp_packet(3))
            cap.udp_send(ts + 0.003, dc, h, 123, 123, ntp_packet(4))

    # ---- hmi-01 polls the three PLCs
    hmi1 = H["hmi-01"]
    s7 = TcpSession(cap, hmi1, H["plc-intake"], 102, t0 + 3)
    s7.exchange(t0 + 3.01, COTP_CR, COTP_CC)
    setup = bytes.fromhex("f0000001000101e0")
    s7.exchange(t0 + 3.02, tpkt_cotp_dt(s7_job(1, setup)), tpkt_cotp_dt(s7_ack_data(1, setup)))
    mb = TcpSession(cap, hmi1, H["plc-filter"], 502, t0 + 3.5)
    en = TcpSession(cap, hmi1, H["plc-pump"], 44818, t0 + 4)
    session = 0x1A2B3C4D
    en.exchange(t0 + 4.01, enip(0x65, 0, b"\x01\x00\x00\x00"), enip(0x65, session, b"\x01\x00\x00\x00"))
    read_var = bytes.fromhex("040112 0a 10 02 0004 0001 84 000000".replace(" ", ""))
    tid = 0
    for n, t in enumerate(range(5, DURATION - 5, POLL)):
        ts = t0 + t + rng.random() * 0.2
        s7.exchange(ts, tpkt_cotp_dt(s7_job(100 + n, read_var)),
                    tpkt_cotp_dt(s7_ack_data(100 + n, b"\x04\x01", b"\xff\x04\x00\x20" + struct.pack("!f", 4.2))))
        tid += 1
        mb.exchange(ts + 0.3, modbus(tid, 1, struct.pack("!BHH", 3, 0, 10)),
                    modbus(tid, 1, bytes([3, 20]) + bytes(rng.randrange(256) for _ in range(20))))
        en.exchange(ts + 0.6, enip(0x6F, session, cip_rr(b"\x4c" + cip_tag_path("Pump1_Speed") + b"\x01\x00")),
                    enip(0x6F, session, cip_rr(b"\xcc\x00\x00\x00\xc4\x00" + struct.pack("<i", 1450))))
        if n % 24 == 12:  # an operator changes a setpoint now and then
            tid += 1
            mb.exchange(ts + 1.0, modbus(tid, 1, struct.pack("!BHH", 6, 40, 350)), modbus(tid, 1, struct.pack("!BHH", 6, 40, 350)))
            en.exchange(ts + 1.2, enip(0x6F, session, cip_rr(b"\x4d" + cip_tag_path("Pump1_SP") + b"\xc4\x00\x01\x00"
                                                             + struct.pack("<i", 1500))),
                        enip(0x6F, session, cip_rr(b"\xcd\x00\x00\x00")))

    # ---- hmi-01 is also an OPC UA server; hist-01 collects from it without security
    hist = H["hist-01"]
    ua = TcpSession(cap, hist, hmi1, 4840, t0 + 6)
    hel = struct.pack("<IIIII", 0, 65536, 65536, 0, 0) + ua_string(f"opc.tcp://hmi-01.{DOMAIN}:4840")
    ua.exchange(t0 + 6.01, opcua(b"HEL", hel), opcua(b"ACK", struct.pack("<IIIII", 0, 65536, 65536, 0, 0)))
    opn = struct.pack("<I", 0) + ua_string("http://opcfoundation.org/UA/SecurityPolicy#None") + struct.pack("<ii", -1, -1)
    opn += struct.pack("<II", 1, 1) + b"\x01\x00" + struct.pack("<H", 446)
    ua.exchange(t0 + 6.02, opcua(b"OPN", opn), opcua(b"OPN", struct.pack("<I", 7) + ua_string(
        "http://opcfoundation.org/UA/SecurityPolicy#None") + struct.pack("<ii", -1, -1) + struct.pack("<II", 1, 1)
        + b"\x01\x00" + struct.pack("<H", 449)))
    seq = 2
    for sid, rsp in ((461, 464), (467, 470), (787, 790)):
        ua.exchange(t0 + 6.03 + seq * 0.01, ua_msg(7, 1, seq, seq, sid), ua_msg(7, 1, seq, seq, rsp))
        seq += 1
    for t in range(10, DURATION - 5, POLL * 2):
        ua.exchange(t0 + t + 0.8, ua_msg(7, 1, seq, seq, 826), ua_msg(7, 1, seq, seq, 829))
        seq += 1

    # ---- plc-filter polls its remote I/O (same VLAN)
    rio = TcpSession(cap, H["plc-filter"], H["rio-filter"], 502, t0 + 2)
    for n, t in enumerate(range(3, DURATION - 2, POLL)):
        rio.exchange(t0 + t + 0.1, modbus(n, 255, struct.pack("!BHH", 2, 0, 16)), modbus(n, 255, b"\x02\x02\x5a\x01"))
        rio.exchange(t0 + t + 0.15, modbus(n, 255, struct.pack("!BHHB", 15, 0, 8, 1) + b"\x0f"),
                     modbus(n, 255, struct.pack("!BHH", 15, 0, 8)))

    # ---- hmi-02 polls the reservoir RTU over DNP3
    hmi2 = H["hmi-02"]
    dn = TcpSession(cap, hmi2, H["rtu-reservoir"], 20000, t0 + 4.5)
    class_read = bytes.fromhex("3c02063c03063c04063c0106")
    for n, t in enumerate(range(6, DURATION - 5, POLL * 2)):
        seqn = n & 0x0F
        dn.exchange(t0 + t + 0.4, dnp3(0xC4, 10, 1, bytes([0xC0 | seqn, 0xC0 | seqn, 0x01]) + class_read),
                    dnp3(0x44, 1, 10, bytes([0xC0 | seqn, 0xC0 | seqn, 0x81, 0x00, 0x00]) + bytes.fromhex(
                        "1e010000010001e803")))
        if n == 30:  # operator opens the inlet valve
            dn.exchange(t0 + t + 1.5, dnp3(0xC4, 10, 1, bytes([0xC0 | seqn, 0xC0 | seqn, 0x05]) +
                                           bytes.fromhex("0c012801000003010000e8030000000000")),
                        dnp3(0x44, 1, 10, bytes([0xC0 | seqn, 0xC0 | seqn, 0x81, 0x00, 0x00])))

    # ---- building automation: Who-Is, I-Am, reads and a write
    bws, bctl = H["bas-ws-01"], H["bas-ctrl-01"]
    cap.udp_broadcast(t0 + 7, bws, "192.168.40.255", 47808, 47808, bacnet(0x0B, 0x00, b"\x10\x08"))
    cap.udp_broadcast(t0 + 7.01, bctl, "192.168.40.255", 47808, 47808, bacnet_iam())
    invoke = 0
    for t in range(8, DURATION - 5, POLL * 3):
        invoke = (invoke + 1) & 0xFF
        req = bytes([0x00, 0x05, invoke, 0x0C, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x19, 0x55])
        ack = bytes([0x30, invoke, 0x0C, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x19, 0x55, 0x3E, 0x44, 0x41, 0xB4, 0x00, 0x00,
                     0x3F])
        cap.udp_send(t0 + t, bws, bctl, 47808, 47808, bacnet(0x0A, 0x04, req))
        cap.udp_send(t0 + t + 0.01, bctl, bws, 47808, 47808, bacnet(0x0A, 0x00, ack))
    wp = bytes([0x00, 0x05, 0x99, 0x0F, 0x0C, 0x00, 0x80, 0x00, 0x02, 0x19, 0x55, 0x3E, 0x44, 0x41, 0xA8, 0x00, 0x00,
                0x3F])
    cap.udp_send(t0 + 300, bws, bctl, 47808, 47808, bacnet(0x0A, 0x04, wp))
    cap.udp_send(t0 + 300.01, bctl, bws, 47808, 47808, bacnet(0x0A, 0x00, bytes([0x20, 0x99, 0x0F])))

    # ---- PROFINET: plc-intake discovers its ET 200 I/O, then exchanges cyclic data
    intake = H["plc-intake"]
    cap.add(t0 + 0.5, pn_dcp_identify_request(intake.mac))
    cap.add(t0 + 0.51, pn_dcp_identify_response(ET200_MAC, intake.mac, "et200sp-intake"))
    for n, t in enumerate(range(1, DURATION, POLL)):
        cap.add(t0 + t + 0.05, pn_cyclic(ET200_MAC, intake.mac, n))
        cap.add(t0 + t + 0.06, pn_cyclic(intake.mac, ET200_MAC, n))

    # ---- the engineering workstation changes plc-intake's logic (download, stop, start)
    ews = H["ews-01"]
    eng = TcpSession(cap, ews, intake, 102, t0 + 200)
    eng.exchange(t0 + 200.01, COTP_CR, COTP_CC)
    eng.exchange(t0 + 200.02, tpkt_cotp_dt(s7_job(1, setup)), tpkt_cotp_dt(s7_ack_data(1, setup)))
    szl = bytes.fromhex("000112041144010000")
    eng.exchange(t0 + 200.1, tpkt_cotp_dt(s7_userdata(2, szl, bytes.fromhex("ff09000400110001"))),
                 tpkt_cotp_dt(s7_userdata(2, bytes.fromhex("000112081284010000000000"), b"\xff\x09\x00\x00")))
    stop = bytes.fromhex("290000000000095f50524f4752414d")
    eng.exchange(t0 + 201, tpkt_cotp_dt(s7_job(3, stop)), tpkt_cotp_dt(s7_ack_data(3, b"\x29")))
    blk = b"_0A00001P"
    eng.exchange(t0 + 202, tpkt_cotp_dt(s7_job(4, b"\x1a\x00\x01\x00\x00\x00\x00\x00" + bytes([len(blk)]) + blk)),
                 tpkt_cotp_dt(s7_ack_data(4, b"\x1a")))
    for i in range(3):
        eng.exchange(t0 + 202.2 + i * 0.2, tpkt_cotp_dt(s7_job(5 + i, b"\x1b\x00\x01\x00\x00\x00\x00\x00" +
                                                            bytes([len(blk)]) + blk)),
                     tpkt_cotp_dt(s7_ack_data(5 + i, b"\x1b\x00", bytes(rng.randrange(256) for _ in range(200)))))
    eng.exchange(t0 + 203, tpkt_cotp_dt(s7_job(9, b"\x1c\x00\x01\x00\x00\x00\x00\x00" + bytes([len(blk)]) + blk)),
                 tpkt_cotp_dt(s7_ack_data(9, b"\x1c")))
    start = bytes.fromhex("28000000000000fd000009505f50524f4752414d")
    eng.exchange(t0 + 204, tpkt_cotp_dt(s7_job(10, start)), tpkt_cotp_dt(s7_ack_data(10, b"\x28")))
    eng.close(t0 + 205)

    # ews-01 identifies devices and uses clear-text admin on plc-pump
    idq = TcpSession(cap, ews, H["plc-filter"], 502, t0 + 210)
    devid = bytes([0x2B, 0x0E, 0x01, 0x00, 0x00, 0x00, 0x03])
    for oid, val in ((0, b"Schneider Electric"), (1, b"BMX P34 2020"), (2, b"v3.20")):
        devid += bytes([oid, len(val)]) + val
    idq.exchange(t0 + 210.1, modbus(1, 1, b"\x2b\x0e\x01\x00"), modbus(1, 1, devid))
    idq.close(t0 + 211)
    cap.udp_send(t0 + 212, ews, H["plc-pump"], 50001, 44818, enip(0x63, 0))
    cap.udp_send(t0 + 212.01, H["plc-pump"], ews, 44818, 50001, enip(0x63, 0, enip_identity_item()))
    tn = TcpSession(cap, ews, H["plc-pump"], 23, t0 + 220)
    tn.exchange(t0 + 220.1, b"\xff\xfd\x18\xff\xfd\x20", b"\xff\xfb\x18login: ")
    tn.exchange(t0 + 221, b"admin\r\n", b"Password: ")
    tn.exchange(t0 + 222, b"********\r\n", b"\r\n1756-EN2T> ")
    tn.close(t0 + 230)
    web = TcpSession(cap, ews, H["plc-pump"], 80, t0 + 240)
    web.exchange(t0 + 240.1, b"GET /home.asp HTTP/1.1\r\nHost: 192.168.10.12\r\n\r\n",
                 b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>Module status</html>")
    web.close(t0 + 241)

    if week2:
        # a week later the laptop and the internet access are gone, but an unknown Raspberry Pi
        # has been plugged into the control network and reads (and once writes) plc-filter
        pi = Host("unknown-pi", "192.168.10.77", "b8:27:eb:10:00:77", 10)
        cap.add(t0 + 0.9, arp(pi, pi.gateway, pi.vlan))
        sess = TcpSession(cap, pi, H["plc-filter"], 502, t0 + 100)
        for n, t in enumerate(range(100, DURATION - 10, 30)):
            sess.exchange(t0 + t + 0.2, modbus(n, 1, struct.pack("!BHH", 3, 0, 20)),
                          modbus(n, 1, bytes([3, 40]) + bytes(40)))
        sess.exchange(t0 + 480.3, modbus(99, 1, struct.pack("!BHH", 6, 41, 0)), modbus(99, 1, struct.pack("!BHH", 6, 41, 0)))
        sess.close(end - 2)
        for s in (s7, mb, en, ua, rio, dn):
            s.close(end - 1)
        return cap

    # ews-01 reaches a vendor portal on the internet
    vp = TcpSession(cap, ews, H["vendor-portal"], 443, t0 + 260)
    vp.exchange(t0 + 260.1, b"\x16\x03\x01\x00\x40" + bytes(64), b"\x16\x03\x03\x00\x40" + bytes(64))
    vp.close(t0 + 262)

    # ---- enterprise laptop: normal IT, plus RDP to the EWS and a Modbus write straight to a PLC
    fs = H["fs-01"]
    smb = TcpSession(cap, lap, fs, 445, t0 + 30)
    smb.exchange(t0 + 30.1, b"\x00\x00\x00\x45\xfeSMB" + bytes(64), b"\x00\x00\x00\x45\xfeSMB" + bytes(64))
    smb.close(t0 + 31)
    ww = TcpSession(cap, lap, H["web"], 443, t0 + 40)
    ww.exchange(t0 + 40.1, b"\x16\x03\x01\x00\x40" + bytes(64), b"\x16\x03\x03\x00\x40" + bytes(64))
    ww.close(t0 + 41)
    sql = TcpSession(cap, lap, hist, 1433, t0 + 60)
    sql.exchange(t0 + 60.1, b"\x12\x01\x00\x2f" + bytes(43), b"\x04\x01\x00\x25" + bytes(33))
    sql.close(t0 + 61)
    rdp = TcpSession(cap, lap, ews, 3389, t0 + 400)
    for i in range(20):
        rdp.exchange(t0 + 400.5 + i, b"\x03\x00\x00\x13" + bytes(15), b"\x03\x00\x00\x13" + bytes(15))
    rdp.close(t0 + 425)
    w = TcpSession(cap, lap, H["plc-filter"], 502, t0 + 450)
    w.exchange(t0 + 450.1, modbus(1, 1, struct.pack("!BHHB", 16, 40, 2, 4) + struct.pack("!HH", 0, 0)),
               modbus(1, 1, struct.pack("!BHH", 16, 40, 2)))
    w.close(t0 + 451)

    for s in (s7, mb, en, ua, rio, dn):
        s.close(end - 1)
    return cap


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "samples"))
    ap.add_argument("--pcapng", action="store_true", help="also write a pcapng copy")
    args = ap.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    cap = build()
    cap.write_pcap(out / "demo-water-plant.pcap")
    print(f"wrote {out / 'demo-water-plant.pcap'} ({len(cap.frames)} frames)")
    if args.pcapng:
        cap.write_pcapng(out / "demo-water-plant.pcapng")
        print(f"wrote {out / 'demo-water-plant.pcapng'}")
    week2 = build(week2=True)
    week2.write_pcap(out / "demo-water-plant-week2.pcap")
    print(f"wrote {out / 'demo-water-plant-week2.pcap'} ({len(week2.frames)} frames)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
