"""Unit tests for the protocol decoders, using frames built by scripts/make_samples.py."""

import struct

import make_samples as ms
from pcap2inventory.decode import decode
from pcap2inventory.pcapread import Frame
from pcap2inventory.protocols import classify

C = ms.Host("client", "192.168.1.10", "00:11:22:33:44:55", None)
S = ms.Host("server", "192.168.1.20", "00:0e:8c:00:00:01", None)


def tcp_pkt(payload, dport, to_server=True):
    src, dst = (C, S) if to_server else (S, C)
    sport, dp = (50000, dport) if to_server else (dport, 50000)
    l4 = ms.tcp(src.ip, dst.ip, sport, dp, 1, 1, 0x18, payload)
    frame = ms.ether(src.mac, dst.mac, 0x0800, ms.ipv4(src.ip, dst.ip, 6, l4))
    return decode(Frame(0.0, 1, frame))


def udp_pkt(payload, sport, dport, src=C, dst=S):
    frame = ms.ether(src.mac, dst.mac, 0x0800, ms.ipv4(src.ip, dst.ip, 17, ms.udp(src.ip, dst.ip, sport, dport, payload)))
    return decode(Frame(0.0, 1, frame))


def test_decode_vlan_tag():
    frame = ms.ether(C.mac, S.mac, 0x0800, ms.ipv4(C.ip, S.ip, 17, ms.udp(C.ip, S.ip, 1, 2, b"x")), vlan=42)
    p = decode(Frame(0.0, 1, frame))
    assert p.vlan == 42 and p.src_ip == C.ip and p.dport == 2


def test_modbus_read_and_write():
    h = classify(tcp_pkt(ms.modbus(1, 1, struct.pack("!BHH", 3, 0, 10)), 502))
    assert (h.protocol, h.op, h.method, h.server_is_dst) == ("Modbus/TCP", "read", "payload", True)
    h = classify(tcp_pkt(ms.modbus(2, 1, struct.pack("!BHH", 6, 40, 350)), 502))
    assert h.op == "write" and "Write Single Register" in h.detail


def test_modbus_response_has_no_operation():
    h = classify(tcp_pkt(ms.modbus(1, 1, b"\x03\x02\x00\x01"), 502, to_server=False))
    assert h.op is None


def test_modbus_device_identification():
    resp = bytes([0x2B, 0x0E, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 4]) + b"Acme" + bytes([1, 3]) + b"X10"
    h = classify(tcp_pkt(ms.modbus(1, 1, resp), 502, to_server=False))
    assert h.identity["vendor"] == "Acme" and h.identity["product_code"] == "X10" and h.identity_of == "src"


def test_s7_functions():
    stop = bytes.fromhex("290000000000095f50524f4752414d")
    h = classify(tcp_pkt(ms.tpkt_cotp_dt(ms.s7_job(1, stop)), 102))
    assert (h.protocol, h.op) == ("S7comm", "control")
    h = classify(tcp_pkt(ms.tpkt_cotp_dt(ms.s7_job(2, b"\x1b\x00")), 102))
    assert h.op == "program" and h.detail == "Download block"
    h = classify(tcp_pkt(ms.COTP_CR, 102))
    assert h.protocol == "ISO-TSAP" and h.op == "session"


def test_s7comm_plus_and_unknown_iso():
    plus = struct.pack("!BBH", 3, 0, 4 + 3 + 4) + b"\x02\xf0\x80" + b"\x72\x01\x00\x00"
    assert classify(tcp_pkt(plus, 102)).protocol == "S7comm-plus"
    mms = struct.pack("!BBH", 3, 0, 4 + 3 + 4) + b"\x02\xf0\x80" + b"\x01\x00\x01\x00"
    assert classify(tcp_pkt(mms, 102)).protocol == "ISO-TSAP"


def test_dnp3_direct_operate_and_address():
    h = classify(tcp_pkt(ms.dnp3(0xC4, 10, 1, bytes([0xC0, 0xC0, 0x05]) + b"\x0c\x01"), 20000))
    assert (h.protocol, h.op, h.identity["dnp3_address"]) == ("DNP3", "write", 10)
    h = classify(tcp_pkt(ms.dnp3(0xC4, 10, 1, bytes([0xC0, 0xC0, 13])), 20000))
    assert h.op == "control" and h.detail == "Cold Restart"


def test_enip_list_identity():
    reply = ms.enip(0x63, 0, ms.enip_identity_item())
    h = classify(udp_pkt(reply, 44818, 50001, src=S, dst=C))
    assert h.identity["product"] == "1756-L83E/B LOGIX5583E"
    assert h.identity["device_type"] == "Programmable logic controller"
    assert h.identity["vendor"].startswith("Rockwell")
    assert h.identity["firmware"] == "33.011"


def test_cip_write_tag():
    cip = b"\x4d" + ms.cip_tag_path("SP") + b"\xc4\x00\x01\x00" + struct.pack("<i", 1)
    h = classify(tcp_pkt(ms.enip(0x6F, 1, ms.cip_rr(cip)), 44818))
    assert (h.op, h.detail) == ("write", "Write Tag")


def test_bacnet_iam_and_write():
    h = classify(udp_pkt(ms.bacnet_iam(), 47808, 47808))
    assert h.server_is_dst is False and h.identity["bacnet_device_instance"] == 4005
    wp = bytes([0x00, 0x05, 0x01, 0x0F, 0x0C])
    h = classify(udp_pkt(ms.bacnet(0x0A, 0x04, wp), 47808, 47808))
    assert (h.op, h.server_is_dst) == ("write", True)


def test_opcua_security_none_and_read():
    opn = struct.pack("<I", 0) + ms.ua_string("http://opcfoundation.org/UA/SecurityPolicy#None")
    h = classify(tcp_pkt(ms.opcua(b"OPN", opn), 4840))
    assert h.identity.get("opcua_security_none") and "None" in h.detail
    h = classify(tcp_pkt(ms.ua_msg(1, 1, 2, 2, 631), 4840))
    assert (h.op, h.detail) == ("read", "Read")
    h = classify(tcp_pkt(ms.ua_msg(1, 1, 2, 2, 673), 4840))
    assert h.op == "write"


def test_iec104_command():
    asdu = bytes([45, 1, 6, 0, 1, 0, 0x01, 0x00, 0x00, 0x01])
    apdu = bytes([0x68, 4 + len(asdu), 0x00, 0x00, 0x00, 0x00]) + asdu
    h = classify(tcp_pkt(apdu, 2404))
    assert (h.protocol, h.op) == ("IEC 60870-5-104", "write")


def test_profinet_dcp_name():
    frame = ms.pn_dcp_identify_response("00:1b:1b:00:00:01", "00:1b:1b:00:00:02", "io-device-7")
    h = classify(decode(Frame(0.0, 1, frame)))
    assert h.protocol == "PROFINET" and h.identity["profinet_name"] == "io-device-7"


def test_lldp_system_name():
    h = classify(decode(Frame(0.0, 1, ms.lldp("00:80:63:00:00:09", "sw-test", None))))
    assert h.protocol == "LLDP" and h.identity["lldp_name"] == "sw-test"


def test_dns_answer_names_an_address():
    h = classify(udp_pkt(ms.dns_response(1, "hmi.site.example", "192.168.1.5"), 53, 40000, src=S, dst=C))
    assert h.identity["dns_names"] == {"192.168.1.5": "hmi.site.example"}


def test_unknown_port_is_ignored():
    assert classify(tcp_pkt(b"hello", 31337)) is None
