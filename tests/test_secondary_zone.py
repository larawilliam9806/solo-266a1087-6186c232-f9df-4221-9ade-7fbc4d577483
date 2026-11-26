"""SecondaryZone：无副本、串行启用规则、可重叠刷新、传送期间照常权威应答。"""
from __future__ import annotations

import socket
import threading

import pytest

from dns_forwarder.dns_query import query_a_full
from dns_forwarder.zone_transfer import (
    SecondaryDnsService,
    SecondaryZone,
    parse_zone_text,
)

ORIGIN = "corp.local"


def zone_text(serial: int = 1, a_records: dict[str, str] | None = None,
              origin: str = ORIGIN) -> str:
    rows = [
        "@ IN SOA ns1 admin "
        f"{serial} 7200 3600 1209600 30",
        "@ IN NS ns1",
        "ns1 IN A 10.0.0.1",
    ]
    for name, ip in (a_records or {"www": f"10.0.0.{serial % 200}"}).items():
        rows.append(f"{name} IN A {ip}")
    return f"$ORIGIN {origin}.\n$TTL 60\n" + "\n".join(rows) + "\n"


def snap(serial, ips=None):
    return parse_zone_text(zone_text(serial, ips))


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_status_shows_no_replica_before_first_sync():
    mgr = SecondaryZone(ORIGIN)
    st = mgr.status()
    assert st["has_replica"] is False
    assert st["serial"] is None
    assert st["in_use_serial"] is None
    assert "无副本" in st["serial_text"]
    q = mgr.lookup_a("www.corp.local")
    assert q["status"] == "NO_REPLICA"
    assert q["addresses"] == []


def test_first_valid_replica_activates():
    mgr = SecondaryZone(ORIGIN)
    r = mgr.refresh(fetcher=lambda z: snap(2026112601))
    assert r["ok"] and r["activated"] and r["reason"] == "first_sync"
    assert mgr.active_serial == 2026112601
    assert mgr.lookup_a("www.corp.local")["status"] == "OK"


@pytest.mark.parametrize(
    "candidate,active,expected_activated,reason",
    [
        (101, 100, True, "newer_serial"),
        (100, 100, False, "same_serial"),
        (99, 100, False, "older_serial"),
        ((100 + (1 << 31)) & 0xFFFFFFFF, 100, False, "half_circle"),
        # 循环回绕：在用 0xFFFFFFF0，候选 5 -> 更新
        (5, 0xFFFFFFF0, True, "newer_serial"),
    ],
)
def test_activation_serial_rules(candidate, active, expected_activated, reason):
    mgr = SecondaryZone(ORIGIN)
    mgr.refresh(fetcher=lambda z: snap(active))
    r = mgr.refresh(fetcher=lambda z: snap(candidate))
    assert r["activated"] is expected_activated
    assert r["reason"] == reason
    # 未启用时在用序列号保持不变
    assert mgr.active_serial == (candidate if expected_activated else active)


def test_failed_refresh_keeps_old_replica():
    mgr = SecondaryZone(ORIGIN)
    mgr.refresh(fetcher=lambda z: snap(7))

    def boom(_zone):
        raise ConnectionError("tcp reset")

    r = mgr.refresh(fetcher=boom)
    assert r["ok"] is False and r["activated"] is False
    assert r["reason"] == "transfer_failed"
    assert mgr.active_serial == 7
    assert mgr.lookup_a("www.corp.local")["status"] == "OK"


def test_invalid_replica_keeps_old_zone():
    from dns_forwarder.zone_transfer import ZoneValidationError

    mgr = SecondaryZone(ORIGIN)
    mgr.refresh(fetcher=lambda z: snap(7))

    def bad(_zone):
        raise ZoneValidationError("首尾 SOA 不一致")

    r = mgr.refresh(fetcher=bad)
    assert r["reason"] == "validation_failed"
    assert mgr.active_serial == 7


def test_overlap_high_finishes_first_uses_activation_time_baseline():
    """低序号先开始但被卡住；高序号先收齐并启用；低序号之后按启用当时的 10 判旧。"""
    mgr = SecondaryZone(ORIGIN)
    entered = threading.Event()
    release_low = threading.Event()

    def low_fetch(_zone):
        entered.set()
        assert release_low.wait(5)
        return snap(5)

    t_low = threading.Thread(target=mgr.refresh, kwargs={"fetcher": low_fetch})
    t_low.start()
    assert entered.wait(2)
    assert mgr.in_flight_count() == 1

    # 高序号副本在另一个重叠刷新里立即收齐，不必等低序号传送结束
    r_hi = mgr.refresh(fetcher=lambda z: snap(10))
    assert r_hi["activated"] is True
    assert mgr.active_serial == 10
    assert mgr.in_flight_count() == 1  # 低序号仍在传

    release_low.set()
    t_low.join(timeout=3)
    assert not t_low.is_alive()
    assert mgr.active_serial == 10  # 低序号被判 older，未换区


def test_overlap_low_finishes_first_then_high_activates():
    """低序号先收齐 -> 首次启用；高序号后收齐 -> 较新，启用。"""
    mgr = SecondaryZone(ORIGIN)
    entered_high = threading.Event()
    release_high = threading.Event()

    def high_fetch(_zone):
        entered_high.set()
        assert release_high.wait(5)
        return snap(10)

    t_hi = threading.Thread(target=mgr.refresh, kwargs={"fetcher": high_fetch})
    t_hi.start()
    assert entered_high.wait(2)

    r_low = mgr.refresh(fetcher=lambda z: snap(5))
    assert r_low["activated"] and mgr.active_serial == 5

    release_high.set()
    t_hi.join(timeout=3)
    assert not t_hi.is_alive()
    assert mgr.active_serial == 10


def test_two_overlapping_equal_serials_only_first_activates():
    mgr = SecondaryZone(ORIGIN)
    barrier = threading.Barrier(2, timeout=5)

    def fetch(_z):
        barrier.wait()
        return snap(77)

    results = []

    def worker():
        results.append(mgr.refresh(fetcher=fetch))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert sum(1 for r in results if r["activated"]) == 1
    assert mgr.active_serial == 77


def test_authoritative_dns_answers_from_active_zone():
    mgr = SecondaryZone(ORIGIN)
    mgr.refresh(fetcher=lambda z: snap(3, {"git": "10.10.0.20"}))
    port = free_port()
    svc = SecondaryDnsService(mgr, "127.0.0.1", port).start()
    try:
        reply = query_a_full("git.corp.local", "127.0.0.1", port, timeout=3)
        assert reply.rcode == "OK"
        assert reply.addresses == ("10.10.0.20",)
        assert reply.authoritative is True
        nx = query_a_full("ghost.corp.local", "127.0.0.1", port, timeout=3)
        assert nx.rcode == "NXDOMAIN"
        assert nx.authoritative is True
    finally:
        svc.stop()


def test_dns_keeps_serving_old_zone_while_transfer_in_flight():
    mgr = SecondaryZone(ORIGIN)
    mgr.refresh(fetcher=lambda z: snap(1, {"web": "1.1.1.1"}))
    port = free_port()
    svc = SecondaryDnsService(mgr, "127.0.0.1", port).start()

    entered = threading.Event()
    release = threading.Event()

    def slow_fetch(_z):
        entered.set()
        release.wait(5)
        return snap(2, {"web": "2.2.2.2"})

    t = threading.Thread(target=mgr.refresh, kwargs={"fetcher": slow_fetch})
    t.start()
    assert entered.wait(2)
    try:
        # 传送期间仍由旧区权威应答
        during = query_a_full("web.corp.local", "127.0.0.1", port, timeout=3)
        assert during.addresses == ("1.1.1.1",)
        assert during.authoritative is True
    finally:
        release.set()
        t.join(timeout=3)
        svc.stop()

    after = mgr.lookup_a("web.corp.local")
    assert after["addresses"] == ["2.2.2.2"]
