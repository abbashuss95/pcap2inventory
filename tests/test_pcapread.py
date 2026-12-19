import gzip
import struct

import pytest

from conftest import DEMO
from pcap2inventory.pcapread import CaptureError, read_frames


def test_pcap_and_pcapng_give_the_same_frames(tmp_path):
    import make_samples

    cap = make_samples.build()
    cap.write_pcap(tmp_path / "a.pcap")
    cap.write_pcapng(tmp_path / "a.pcapng")
    a = list(read_frames(tmp_path / "a.pcap"))
    b = list(read_frames(tmp_path / "a.pcapng"))
    assert len(a) == len(b) == len(cap.frames)
    assert [f.data for f in a] == [f.data for f in b]
    assert abs(a[0].ts - b[0].ts) < 1e-5


def test_gzip_capture_is_read(tmp_path):
    gz = tmp_path / "demo.pcap.gz"
    gz.write_bytes(gzip.compress(DEMO.read_bytes()))
    assert sum(1 for _ in read_frames(gz)) == sum(1 for _ in read_frames(DEMO))


def test_big_endian_nanosecond_pcap(tmp_path):
    frame = b"\xff" * 6 + b"\x00\x11\x22\x33\x44\x55" + b"\x08\x06" + b"\x00" * 28
    data = struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
    data += struct.pack(">IIII", 100, 500_000_000, len(frame), len(frame)) + frame
    p = tmp_path / "be.pcap"
    p.write_bytes(data)
    frames = list(read_frames(p))
    assert len(frames) == 1 and frames[0].ts == pytest.approx(100.5)


def test_truncated_last_packet_is_ignored(tmp_path):
    p = tmp_path / "cut.pcap"
    p.write_bytes(DEMO.read_bytes()[:-10])
    assert sum(1 for _ in read_frames(p)) == sum(1 for _ in read_frames(DEMO)) - 1


def test_not_a_capture(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_text("hello")
    with pytest.raises(CaptureError):
        list(read_frames(p))
