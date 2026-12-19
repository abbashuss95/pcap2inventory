"""Decode link, network and transport headers into a flat Packet record."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

from .pcapread import (
    LINKTYPE_ETHERNET,
    LINKTYPE_IPV4,
    LINKTYPE_IPV6,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_LINUX_SLL2,
    LINKTYPE_RAW,
    Frame,
)

ETH_IPV4 = 0x0800
ETH_ARP = 0x0806
ETH_IPV6 = 0x86DD
ETH_VLAN = (0x8100, 0x88A8, 0x9100)
ETH_PROFINET = 0x8892
ETH_GOOSE = 0x88B8
ETH_SV = 0x88BA
ETH_LLDP = 0x88CC
ETH_ETHERCAT = 0x88A4

TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10


@dataclass
class Packet:
    ts: float
    length: int
    src_mac: str | None = None
    dst_mac: str | None = None
    vlan: int | None = None
    ethertype: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    ip_proto: int | None = None  # 6 TCP, 17 UDP
    sport: int | None = None
    dport: int | None = None
    tcp_flags: int = 0
    payload: bytes = b""
    l2_payload: bytes = b""  # payload of non-IP ethertypes (ARP, PROFINET...)

    @property
    def transport(self) -> str | None:
        return {6: "tcp", 17: "udp"}.get(self.ip_proto or -1)

    @property
    def is_syn(self) -> bool:
        return bool(self.tcp_flags & TCP_SYN) and not self.tcp_flags & TCP_ACK

    @property
    def is_synack(self) -> bool:
        return bool(self.tcp_flags & TCP_SYN) and bool(self.tcp_flags & TCP_ACK)


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def decode(frame: Frame) -> Packet | None:
    """Decode one frame. Returns None for frames we cannot make sense of."""
    data = frame.data
    pkt = Packet(ts=frame.ts, length=len(data))
    try:
        if frame.linktype == LINKTYPE_ETHERNET:
            if len(data) < 14:
                return None
            pkt.dst_mac, pkt.src_mac = mac_str(data[0:6]), mac_str(data[6:12])
            etype = struct.unpack("!H", data[12:14])[0]
            off = 14
            while etype in ETH_VLAN and len(data) >= off + 4:
                tci, etype = struct.unpack("!HH", data[off : off + 4])
                if pkt.vlan is None:
                    pkt.vlan = tci & 0x0FFF
                off += 4
            if etype <= 1500:  # 802.3 length field (LLC frames): nothing to decode
                pkt.ethertype = None
                return pkt
            pkt.ethertype = etype
            body = data[off:]
        elif frame.linktype == LINKTYPE_LINUX_SLL:
            if len(data) < 16:
                return None
            halen = struct.unpack("!H", data[4:6])[0]
            if halen == 6:
                pkt.src_mac = mac_str(data[6:12])
            pkt.ethertype = struct.unpack("!H", data[14:16])[0]
            body = data[16:]
        elif frame.linktype == LINKTYPE_LINUX_SLL2:
            if len(data) < 20:
                return None
            pkt.ethertype = struct.unpack("!H", data[0:2])[0]
            if data[11] == 6:
                pkt.src_mac = mac_str(data[12:18])
            body = data[20:]
        elif frame.linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
            if not data:
                return None
            pkt.ethertype = ETH_IPV6 if data[0] >> 4 == 6 else ETH_IPV4
            body = data
        else:
            return None

        if pkt.ethertype == ETH_IPV4:
            _decode_ipv4(pkt, body)
        elif pkt.ethertype == ETH_IPV6:
            _decode_ipv6(pkt, body)
        else:
            pkt.l2_payload = body
        return pkt
    except (struct.error, IndexError, ValueError):
        return pkt if pkt.src_mac else None


def _decode_ipv4(pkt: Packet, b: bytes) -> None:
    if len(b) < 20 or b[0] >> 4 != 4:
        return
    ihl = (b[0] & 0x0F) * 4
    total = struct.unpack("!H", b[2:4])[0] or len(b)
    frag = struct.unpack("!H", b[6:8])[0]
    pkt.ip_proto = b[9]
    pkt.src_ip = str(ipaddress.IPv4Address(b[12:16]))
    pkt.dst_ip = str(ipaddress.IPv4Address(b[16:20]))
    if frag & 0x1FFF:  # non-first fragment: no transport header
        pkt.ip_proto = None
        return
    _decode_l4(pkt, b[ihl:total])


def _decode_ipv6(pkt: Packet, b: bytes) -> None:
    if len(b) < 40:
        return
    nxt = b[6]
    pkt.src_ip = str(ipaddress.IPv6Address(b[8:24]))
    pkt.dst_ip = str(ipaddress.IPv6Address(b[24:40]))
    off = 40
    # skip common extension headers
    while nxt in (0, 43, 60) and len(b) >= off + 8:
        nxt, hlen = b[off], (b[off + 1] + 1) * 8
        off += hlen
    pkt.ip_proto = nxt
    _decode_l4(pkt, b[off:])


def _decode_l4(pkt: Packet, b: bytes) -> None:
    if pkt.ip_proto == 6 and len(b) >= 20:
        pkt.sport, pkt.dport = struct.unpack("!HH", b[0:4])
        doff = (b[12] >> 4) * 4
        pkt.tcp_flags = b[13]
        pkt.payload = b[doff:]
    elif pkt.ip_proto == 17 and len(b) >= 8:
        pkt.sport, pkt.dport = struct.unpack("!HH", b[0:4])
        pkt.payload = b[8:]
