"""整区同步 Web API：状态/刷新/直查备上游（绕开缓存）。"""
from __future__ import annotations

import socket

import pytest
from fastapi.testclient import TestClient

from dns_forwarder.main import create_app
from dns_forwarder.upstream import Upstream, UpstreamRegistry
from dns_forwarder.zone_transfer import AxfrTCPServer, SecondaryZone, parse_zone_text

from .axfr_fakes import free_tcp_port
from .fakes import FakeUpstream


def zone_text(serial=1, a_records=None, origin="corp.local"):
    rows = [
        f"@ IN SOA ns1 admin {serial} 7200 3600 1209600 30",
        "@ IN NS ns1",
        "ns1 IN A 10.0.0.1",
    ]
    for name, ip in (a_records or {"www": "10.0.0.10"}).items():
        rows.append(f"{name} IN A {ip}")
    return f"$ORIGIN {origin}.\n$TTL 60\n" + "\n".join(rows) + "\n"


def _free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def env():
    port_a, port_b = _free_udp_port(), _free_udp_port()
    fake_a = FakeUpstream("127.0.0.1", port_a, ip_base=10)
    fake_b = FakeUpstream("127.0.0.1", port_b, ip_base=172)
    registry = UpstreamRegistry([
        Upstream("upstream-a", "A", "127.0.0.1", port_a, 1),
        Upstream("upstream-b", "B", "127.0.0.1", port_b, 2),
    ])
    axfr = AxfrTCPServer(
        "127.0.0.1", 0,
        lambda: parse_zone_text(zone_text(2026112607, {
            "git": "10.10.0.20", "www": "10.10.0.10",
        })),
        chunk_size=1,
    )
    axfr_port = axfr.address[1]
    axfr.start_thread()
    app = create_app(upstreams=registry, refresh_via="local")
    with TestClient(app) as client:
        yield client, app, fake_a, fake_b, axfr_port
    fake_a.stop()
    fake_b.stop()
    axfr.stop()


def test_status_initially_has_no_replica(env):
    c, app, *_ = env
    r = c.get("/api/zone/status")
    assert r.status_code == 200
    data = r.json()
    assert data["has_replica"] is False
    assert data["serial"] is None
    assert data["in_use_serial"] is None
    assert "无副本" in data["serial_text"]
    # 常见别名路径都应可用
    for path in ("/api/zone", "/api/zones", "/api/secondary", "/api/replica/status"):
        assert c.get(path).status_code == 200, path


def test_refresh_via_query_overrides_then_status_and_lookup(env):
    c, app, fa, fb, axfr_port = env
    r = c.post(
        "/api/zone/refresh",
        params={"primary_host": "127.0.0.1", "primary_port": axfr_port},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["activated"] is True
    assert body["active_serial"] == 2026112607

    st = c.get("/api/zone/status").json()
    assert st["has_replica"] is True
    assert st["in_use_serial"] == 2026112607
    assert st["a_records"]["git.corp.local"] == ["10.10.0.20"]

    lk = c.get("/api/zone/lookup", params={"name": "git.corp.local"})
    assert lk.status_code == 200
    assert lk.json()["addresses"] == ["10.10.0.20"]
    assert lk.json()["authoritative"] is True

    # 刷新别名同样有效（相同 serial -> 不重复启用）
    r2 = c.post("/api/secondary/refresh")
    # 该别名在 local 模式下用管理器默认 primary（registry upstream-a UDP 口），
    # TCP 上没有 AXFR 服务 -> 结构化失败而不是 404/500
    assert r2.status_code == 200
    assert r2.json()["ok"] is False


def test_refresh_with_json_body_overrides(env):
    c, app, *_ = env
    axfr_port = env[4]
    r = c.post("/api/zones/refresh", json={
        "primary_host": "127.0.0.1", "primary_port": axfr_port,
    })
    assert r.status_code == 200 and r.json()["activated"]


def test_failed_refresh_returns_structured_error_and_keeps_serial(env):
    c, app, *_ = env
    mgr: SecondaryZone = app.state.zone_manager
    mgr.refresh(fetcher=lambda z: parse_zone_text(zone_text(5)))
    dead = free_tcp_port()  # 无人监听的端口
    r = c.post("/api/zone/refresh", params={"host": "127.0.0.1", "port": dead})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False and body["activated"] is False
    assert mgr.active_serial == 5


def test_direct_query_bypasses_cache_and_hits_secondary(env):
    c, app, fa, fb, _ = env
    # 直查备上游 upstream-b（ip_base=172，第一次查询 -> 172.0.0.1）
    r = c.get("/api/zone/query", params={"name": "git.corp.local"})
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "OK"
    assert data["addresses"] == ["172.0.0.1"]
    assert data["upstream_id"] == "upstream-b"
    assert data["cached_hit"] is False
    assert data["cache_bypassed"] is True

    # 再查一次：FakeUpstream 调用号增加，但转发缓存始终应为空
    c.get("/api/zone/query", params={"name": "git.corp.local"})
    cache = c.get("/api/cache").json()
    assert cache["stats"]["entries"] == 0

    # 别名路径
    r2 = c.get("/api/direct-query", params={"domain": "git.corp.local"})
    assert r2.status_code == 200 and r2.json()["addresses"]


def test_direct_query_does_not_share_forwarder_cache(env):
    c, *_ = env
    # 先走转发解析（写缓存），直查仍真实打备上游且不带缓存命中
    c.get("/api/resolve", params={"name": "cached.example"})
    r = c.get("/api/zone/query", params={"name": "cached.example"})
    assert r.json()["cached_hit"] is False
    assert r.json()["cache_bypassed"] is True


def test_query_missing_name_is_400(env):
    c, *_ = env
    assert c.get("/api/zone/query").status_code == 400
    assert c.get("/api/zone/lookup").status_code == 422


def test_injected_manager_used_for_status_and_local_query():
    mgr = SecondaryZone("corp.local")
    mgr.refresh(fetcher=lambda z: parse_zone_text(zone_text(321, {"db": "10.2.2.2"})))
    app = create_app(secondary=mgr)
    with TestClient(app) as c:
        st = c.get("/api/zone/status").json()
        assert st["serial"] == 321
        r = c.get("/api/zone/query", params={"name": "db.corp.local", "via": "local"})
        assert r.json()["addresses"] == ["10.2.2.2"]
        assert r.json()["source"] == "secondary-local"


def test_page_contains_zone_refresh_entry(env):
    c, *_ = env
    html = c.get("/").text
    assert "btn-zone-refresh" in html
    assert "整区刷新" in html or "整区同步" in html
    assert "直查备上游" in html


def test_role_word_upstream_paths_map_to_secondary(env):
    c, *_ = env
    r = c.get("/api/upstreams/secondary/query", params={"name": "role.example"})
    assert r.status_code == 200
    assert r.json()["upstream_id"] == "upstream-b"
    # 本地模式下 role 路径的刷新直接走进程内管理器（连不上默认主上游 -> 结构化失败）
    rr = c.post("/api/upstreams/secondary/refresh")
    assert rr.status_code == 200
    assert rr.json()["ok"] is False
