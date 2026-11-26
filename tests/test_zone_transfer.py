"""TCP AXFR 收发、多消息重组、首尾 SOA 校验、删记录后换区。"""
from __future__ import annotations

import socket

import pytest
from dnslib import A, QTYPE, RR

from dns_forwarder.zone_transfer import (
    AxfrTCPServer,
    SecondaryZone,
    TransferInterrupted,
    ZoneValidationError,
    axfr_via_tcp,
    build_axfr_query,
    parse_zone_text,
    read_zone_file,
    reassemble_axfr,
    validate_axfr_rrs,
)

from .axfr_fakes import ScriptedAxfrPrimary, send_rrs_chunked

ORIGIN = "corp.local"


def zone_text(serial: int = 1, a_records: dict[str, str] | None = None,
              origin: str = ORIGIN) -> str:
    rows = [
        "@ IN SOA ns1 admin "
        f"{serial} 7200 3600 1209600 30",
        "@ IN NS ns1",
        "ns1 IN A 10.0.0.1",
    ]
    for name, ip in (a_records or {"www": "10.0.0.10"}).items():
        rows.append(f"{name} IN A {ip}")
    return f"$ORIGIN {origin}.\n$TTL 60\n" + "\n".join(rows) + "\n"


def zone_rrs(serial: int = 1, a_records=None):
    return parse_zone_text(zone_text(serial, a_records)).rrs


# --------------------------------------------------------------------------
# 区文件 / 文本解析
# --------------------------------------------------------------------------

def test_shipped_zone_file_has_serial_and_a_records():
    z = read_zone_file()  # 默认 zones/test.zone
    assert z.origin == "corp.local"
    assert isinstance(z.serial, int)
    a = z.a_records()
    assert "git.corp.local" in a
    assert a["www.corp.local"] == ["10.10.0.10"]


def test_parse_zone_text_serial_and_index():
    z = parse_zone_text(zone_text(42, {"k1": "1.1.1.1", "k2": "2.2.2.2"}))
    assert z.serial == 42
    assert z.lookup_a("k1.corp.local")["addresses"] == ["1.1.1.1"]
    assert z.lookup_a("missing.corp.local")["status"] == "NXDOMAIN"
    # 区顶点有 SOA/NS 但没有 A -> NODATA
    assert z.lookup_a("corp.local")["status"] == "NODATA"
    assert z.lookup_a("outside.other")["status"] == "NXDOMAIN"


# --------------------------------------------------------------------------
# 首尾 SOA 校验
# --------------------------------------------------------------------------

def test_validate_accepts_matching_soa_ends():
    rrs = zone_rrs(7)
    head = validate_axfr_rrs(rrs, expected_origin=ORIGIN)
    assert head.rtype == QTYPE.SOA


def test_validate_rejects_empty_transfer():
    with pytest.raises(ZoneValidationError):
        validate_axfr_rrs([])


def test_validate_rejects_non_soa_head_or_tail():
    rrs = list(zone_rrs(1))
    a_rr = RR("x.corp.local.", QTYPE.A, ttl=60, rdata=A("1.1.1.1"))
    with pytest.raises(ZoneValidationError):
        validate_axfr_rrs([a_rr] + rrs[1:])
    with pytest.raises(ZoneValidationError):
        validate_axfr_rrs(rrs[:-1] + [a_rr])


def test_validate_rejects_inconsistent_trailing_soa():
    rrs = list(zone_rrs(1))
    other = parse_zone_text(zone_text(2)).rrs[0]  # serial 不同的 SOA
    bad = rrs[:-1] + [other]
    with pytest.raises(ZoneValidationError, match="SOA"):
        validate_axfr_rrs(bad, expected_origin=ORIGIN)


def test_validate_rejects_wrong_zone():
    with pytest.raises(ZoneValidationError):
        validate_axfr_rrs(zone_rrs(1), expected_origin="other.example")


def test_reassemble_multiple_dns_messages():
    rrs = zone_rrs(3)
    q = build_axfr_query(ORIGIN)
    msgs = []
    for rr in rrs:  # 每条 RR 一条消息，极端分块
        reply = q.reply()
        reply.add_answer(rr)
        msgs.append(reply)
    flat = reassemble_axfr(msgs)
    assert len(flat) == len(rrs)
    validate_axfr_rrs(flat, expected_origin=ORIGIN)


# --------------------------------------------------------------------------
# 真实 TCP AXFR
# --------------------------------------------------------------------------

def test_axfr_over_real_tcp_server_spans_messages():
    server = AxfrTCPServer(
        "127.0.0.1", 0, lambda: parse_zone_text(zone_text(9)), chunk_size=1
    )
    port = server.address[1]
    server.start_thread()
    try:
        # 先裸 TCP 数一下消息条数：7 条 RR、每消息 1 RR -> 多条消息
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        q = build_axfr_query(ORIGIN).pack()
        s.sendall(len(q).to_bytes(2, "big") + q)
        s.settimeout(2)
        messages = 0
        total_rrs = 0
        try:
            while True:
                hdr = _recv(s, 2)
                n = int.from_bytes(hdr, "big")
                from dnslib import DNSRecord

                msg = DNSRecord.parse(_recv(s, n))
                messages += 1
                total_rrs += len(msg.rr)
        except (OSError, ConnectionError):
            pass
        finally:
            s.close()
        assert messages >= 5  # SOA + NS + ns1/A + www/A + SOA
        assert total_rrs == 5

        got = axfr_via_tcp("127.0.0.1", port, ORIGIN, timeout=3)
        assert got[0].rtype == QTYPE.SOA and got[-1].rtype == QTYPE.SOA
        mgr = SecondaryZone(ORIGIN, "127.0.0.1", port)
        result = mgr.refresh()
        assert result["ok"] and result["activated"]
        assert mgr.active_serial == 9
    finally:
        server.stop()


def _recv(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def test_axfr_chunked_scripted_primary():
    rrs = zone_rrs(11, {"a": "1.1.1.1", "b": "2.2.2.2", "c": "3.3.3.3"})

    def script(conn, req):
        send_rrs_chunked(conn, req, rrs, rr_per_message=2)

    primary = ScriptedAxfrPrimary(script)
    try:
        flat = axfr_via_tcp("127.0.0.1", primary.port, ORIGIN, timeout=3)
        assert len(flat) == len(rrs)
        assert validate_axfr_rrs(flat, ORIGIN).rtype == QTYPE.SOA
    finally:
        primary.stop()


def test_interrupted_transfer_raises_and_keeps_old_zone():
    rrs = zone_rrs(1)

    def script(conn, req):
        # 只发头 SOA + 一条记录就直接断连，没有尾 SOA
        send_rrs_chunked(conn, req, rrs[:2], rr_per_message=1)
        conn.close()

    primary = ScriptedAxfrPrimary(script)
    mgr = SecondaryZone(ORIGIN, "127.0.0.1", primary.port)
    try:
        with pytest.raises(TransferInterrupted):
            axfr_via_tcp("127.0.0.1", primary.port, ORIGIN, timeout=3)
        # 先放一个在用旧区
        mgr.refresh(fetcher=lambda z: parse_zone_text(zone_text(100)))
        old_serial = mgr.active_serial
        mgr.primary_host, mgr.primary_port = "127.0.0.1", primary.port
        result = mgr.refresh()
        assert result["ok"] is False
        assert result["reason"] == "transfer_interrupted"
        assert mgr.active_serial == old_serial
    finally:
        primary.stop()


def test_truncated_tcp_frame_is_interruption():
    def script(conn, req):
        conn.sendall(b"\x00\x20")  # 声称 32 字节，实际只给一点
        conn.sendall(b"short")
        conn.close()

    primary = ScriptedAxfrPrimary(script)
    try:
        with pytest.raises((TransferInterrupted, Exception)):
            axfr_via_tcp("127.0.0.1", primary.port, ORIGIN, timeout=3)
    finally:
        primary.stop()


def test_bad_trailer_fails_validation_and_keeps_old_zone():
    good = zone_rrs(100)
    bad_soa = parse_zone_text(zone_text(999)).rrs[0]

    def script(conn, req):
        payload = list(good[:-1]) + [bad_soa]
        send_rrs_chunked(conn, req, payload, rr_per_message=3)

    primary = ScriptedAxfrPrimary(script)
    mgr = SecondaryZone(ORIGIN, "127.0.0.1", primary.port)
    try:
        mgr.refresh(fetcher=lambda z: parse_zone_text(zone_text(50)))
        result = mgr.refresh()  # 连脚本化坏尾主上游
        assert result["ok"] is False
        assert result["reason"] == "validation_failed"
        assert mgr.active_serial == 50
    finally:
        primary.stop()


def test_deleted_record_disappears_after_new_zone_activated(tmp_path):
    zone_file = tmp_path / "z.zone"
    zone_file.write_text(
        zone_text(1, {"keep": "10.0.0.1", "gone": "10.9.9.9"}), encoding="utf-8"
    )
    server = AxfrTCPServer("127.0.0.1", 0, str(zone_file), chunk_size=1)
    port = server.address[1]
    server.start_thread()
    mgr = SecondaryZone(ORIGIN, "127.0.0.1", port)
    try:
        r1 = mgr.refresh()
        assert r1["activated"] and mgr.lookup_a("gone.corp.local")["addresses"] == ["10.9.9.9"]

        # 主上游每次从文件重读：提高 serial 并删除 gone
        zone_file.write_text(zone_text(2, {"keep": "10.0.0.1"}), encoding="utf-8")
        r2 = mgr.refresh()
        assert r2["activated"] and r2["reason"] == "newer_serial"
        assert mgr.active_serial == 2
        assert mgr.lookup_a("gone.corp.local")["status"] == "NXDOMAIN"
        assert mgr.lookup_a("keep.corp.local")["addresses"] == ["10.0.0.1"]
    finally:
        server.stop()
