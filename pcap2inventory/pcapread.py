"""Minimal, dependency-free readers for classic pcap and pcapng files.

Only what an inventory needs is implemented: packet bytes, timestamp and link type.
"""

from __future__ import annotations

import gzip
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_LINUX_SLL2 = 276

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


class CaptureError(ValueError):
    """Raised when a file is not a readable pcap or pcapng capture."""


@dataclass(frozen=True)
class Frame:
    ts: float
    linktype: int
    data: bytes


def open_capture(path: str | Path) -> BinaryIO:
    """Open a capture, transparently handling .gz compression."""
    path = Path(path)
    with path.open("rb") as fh:
        head = fh.read(2)
    if head == b"\x1f\x8b":
        return gzip.open(path, "rb")  # type: ignore[return-value]
    return path.open("rb")


def read_frames(path: str | Path) -> Iterator[Frame]:
    """Yield frames from a pcap or pcapng file (optionally gzip-compressed)."""
    with open_capture(path) as fh:
        magic = fh.read(4)
        if magic in PCAP_MAGICS:
            yield from _read_pcap(fh, magic)
        elif magic == PCAPNG_SHB:
            yield from _read_pcapng(fh, magic)
        else:
            raise CaptureError(
                f"{Path(path).name}: not a pcap or pcapng file (first bytes {magic.hex() or 'empty'})"
            )


def _read_pcap(fh: BinaryIO, magic: bytes) -> Iterator[Frame]:
    endian, tick = PCAP_MAGICS[magic]
    rest = fh.read(20)
    if len(rest) < 20:
        raise CaptureError("truncated pcap global header")
    _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHiIII", rest)
    linktype &= 0x0FFFFFFF
    rec = struct.Struct(endian + "IIII")
    while True:
        hdr = fh.read(16)
        if len(hdr) < 16:
            return
        sec, frac, incl, _orig = rec.unpack(hdr)
        data = fh.read(incl)
        if len(data) < incl:
            return  # truncated last packet: stop quietly, like Wireshark does
        yield Frame(sec + frac * tick, linktype, data)


def _read_pcapng(fh: BinaryIO, first: bytes) -> Iterator[Frame]:
    endian = "<"
    interfaces: list[tuple[int, float]] = []  # (linktype, seconds per tick)
    block_type_raw = first
    while True:
        if block_type_raw is None:
            block_type_raw = fh.read(4)
        if len(block_type_raw) < 4:
            return
        len_raw = fh.read(4)
        if len(len_raw) < 4:
            return
        if block_type_raw == PCAPNG_SHB:
            bom = fh.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            total = struct.unpack(endian + "I", len_raw)[0]
            body = bom + fh.read(total - 16)
            interfaces = []  # a new section resets interface numbering
        else:
            total = struct.unpack(endian + "I", len_raw)[0]
            if total < 12:
                raise CaptureError("corrupt pcapng block length")
            body = fh.read(total - 12)
        fh.read(4)  # trailing block length
        btype = struct.unpack(endian + "I", block_type_raw)[0]
        block_type_raw = None  # type: ignore[assignment]

        if btype == 0x00000001:  # Interface Description Block
            linktype = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append((linktype, _if_tsresol(body[8:], endian)))
        elif btype == 0x00000006:  # Enhanced Packet Block
            if len(body) < 20:
                continue
            if_id, ts_hi, ts_lo, cap_len, _orig = struct.unpack(endian + "IIIII", body[:20])
            if if_id >= len(interfaces):
                continue
            linktype, tick = interfaces[if_id]
            yield Frame(((ts_hi << 32) | ts_lo) * tick, linktype, body[20 : 20 + cap_len])
        elif btype == 0x00000003:  # Simple Packet Block (no timestamp)
            if not interfaces:
                continue
            orig = struct.unpack(endian + "I", body[:4])[0]
            yield Frame(0.0, interfaces[0][0], body[4 : 4 + orig])
        # other blocks (name resolution, statistics, custom) are skipped


def _if_tsresol(options: bytes, endian: str) -> float:
    """Read the if_tsresol option; default is microseconds."""
    i = 0
    while i + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[i : i + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            v = options[i + 4]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
        i += 4 + ((length + 3) & ~3)
    return 1e-6
