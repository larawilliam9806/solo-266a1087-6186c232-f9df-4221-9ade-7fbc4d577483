"""本地 DNS 上游 / 主上游 / 备上游（dnslib）+ HTTP 控制口。

通过环境变量 ``ROLE`` 选择角色：

- ``mock``（默认）：原有行为。``nx.`` 开头回 NXDOMAIN（带 SOA），
  其他 A 查询按上游 id + 域名派生稳定地址，可用 HTTP 控制口调延迟。
- ``primary``：主上游。每次 TCP AXFR（以及每次 UDP 查询）都从
  ``ZONE_FILE`` 重新读取固定测试区的序列号与 A 记录；AXFR 按
  ``AXFR_CHUNK_SIZE`` 拆成多条 DNS 消息经 TCP 发送。
- ``secondary``：备上游。持有“在用区”，UDP/TCP 53 端口从在用区给权威应答，
  传送期间照常应答；HTTP 控制口提供整区刷新与状态：
  * ``POST/GET /zone/refresh``（别名 ``/refresh``）
  * ``GET /zone/status``（别名 ``/zone``）
  * ``GET /zone/query?name=...``（直接查在用区）

所有角色都保留：
- GET/POST /delay   读取 / 修改答复延迟
- GET  /stats
- POST /reset
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 同时支持 ``python -m mock_upstream.server`` 与 ``python mock_upstream/server.py``
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from dnslib import A, QTYPE, RCODE, RR, SOA, DNSRecord  # noqa: E402
from dnslib.server import BaseResolver, DNSServer  # noqa: E402

from dns_forwarder.zone_transfer import (  # noqa: E402
    AxfrTCPServer,
    SecondaryDnsService,
    SecondaryZone,
    read_zone_file,
)

# ---------- 可调参数（环境变量） ----------
UPSTREAM_ID = os.getenv("UPSTREAM_ID", "upstream-a")
ROLE = os.getenv("ROLE", "mock").strip().lower()
DNS_PORT = int(os.getenv("DNS_PORT", "53"))
CONTROL_PORT = int(os.getenv("CONTROL_PORT", "8080"))
A_TTL = int(os.getenv("A_TTL", "60"))
SOA_TTL = int(os.getenv("SOA_TTL", "30"))
SOA_MINIMUM = int(os.getenv("SOA_MINIMUM", "30"))
BIND_ADDR = os.getenv("BIND_ADDR", "0.0.0.0")

# 不同上游派生不同网段，页面上一眼能看出是谁答的
IP_BASE = int(os.getenv("IP_BASE", "10"))

# 主 / 备角色参数（兼容多种常见环境变量命名）
ZONE_NAME = os.getenv("ZONE_NAME") or os.getenv("ZONE") or os.getenv("ZONE_ORIGIN") or "corp.local"
ZONE_FILE = (
    os.getenv("ZONE_FILE")
    or os.getenv("ZONE_PATH")
    or os.getenv("ZONE_FILE_PATH")
    or os.getenv("ZONEFILE")
    or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "zones", "test.zone")
)
AXFR_CHUNK_SIZE = int(os.getenv("AXFR_CHUNK_SIZE") or os.getenv("CHUNK_SIZE") or "1")
PRIMARY_HOST = (
    os.getenv("PRIMARY_HOST")
    or os.getenv("MASTER_HOST")
    or os.getenv("PRIMARY_DNS_HOST")
    or os.getenv("UPSTREAM_A_HOST")
    or "upstream-a"
)
PRIMARY_DNS_PORT = int(
    os.getenv("PRIMARY_DNS_PORT")
    or os.getenv("PRIMARY_PORT")
    or os.getenv("MASTER_PORT")
    or os.getenv("UPSTREAM_A_DNS_PORT")
    or "53"
)

_state_lock = threading.Lock()
_state = {
    "delay_seconds": float(os.getenv("INITIAL_DELAY", "0")),
    "queries": 0,
}

# secondary 角色在 main() 中赋值；控制口 handler 通过它驱动刷新
ZONE_MANAGER: SecondaryZone | None = None
# primary 角色的区文件路径（控制口展示用）
ZONE_FILE_ACTIVE: str = ZONE_FILE


def _derived_ip(upstream_id: str, qname: str) -> str:
    """根据上游 id + 域名派生稳定的 A 记录地址。"""
    digest = hashlib.sha1(f"{upstream_id}:{qname}".encode()).digest()
    return f"{IP_BASE}.{digest[0]}.{digest[1]}.{digest[2]}"


def _apply_delay_and_count() -> float:
    with _state_lock:
        delay = _state["delay_seconds"]
        _state["queries"] += 1
    if delay > 0:
        # 每个查询在自己的线程里 sleep，不阻塞其他查询
        threading.Event().wait(delay)
    return delay


def _mock_reply(request: DNSRecord) -> DNSRecord:
    """原有 mock 上游行为，抽成函数供各角色复用 / 兜底。"""
    reply = request.reply()
    q = request.q
    qname = str(q.qname).rstrip(".")
    qtype = QTYPE[q.qtype]

    zone = "mock.internal"
    soa_rr = RR(
        zone,
        QTYPE.SOA,
        ttl=SOA_TTL,
        rdata=SOA(
            mname=f"ns1.{zone}",
            rname=f"admin.{zone}",
            times=(2026010100, 7200, 3600, 1209600, SOA_MINIMUM),
        ),
    )

    if qname.startswith("nx."):
        reply.header.rcode = RCODE.NXDOMAIN
        reply.add_auth(soa_rr)
        return reply

    if qtype == "A":
        reply.add_answer(
            RR(qname, QTYPE.A, ttl=A_TTL, rdata=A(_derived_ip(UPSTREAM_ID, qname)))
        )
        return reply

    reply.add_auth(soa_rr)
    return reply


class MockResolver(BaseResolver):
    def resolve(self, request: DNSRecord, handler) -> DNSRecord:
        _apply_delay_and_count()
        return _mock_reply(request)


class PrimaryResolver(BaseResolver):
    """主上游 UDP 解析：固定测试区内的名字按区文件权威应答；区外走 mock。"""

    def resolve(self, request: DNSRecord, handler) -> DNSRecord:
        _apply_delay_and_count()
        q = request.q
        qname = str(q.qname).rstrip(".").lower()
        qtype = QTYPE[q.qtype]
        try:
            zone = read_zone_file(ZONE_FILE_ACTIVE)
        except Exception:
            return _mock_reply(request)

        if qname != zone.origin and not qname.endswith("." + zone.origin):
            return _mock_reply(request)

        reply = request.reply()
        reply.header.aa = 1

        if qtype == "SOA":
            reply.add_answer(zone.soa_rr())
            return reply

        if qtype == "A":
            rows = zone.a_index.get(qname)
            if rows:
                for ip, ttl in rows:
                    reply.add_answer(RR(qname + ".", QTYPE.A, ttl=ttl, rdata=A(ip)))
                return reply
            if qname not in zone.known_names:
                reply.header.rcode = RCODE.NXDOMAIN
            reply.add_auth(zone.soa_rr())
            return reply

        # 其他类型（NS 等）：区里有就给，否则 NODATA + SOA
        matching = [
            rr for rr in zone.zone_rrs
            if str(rr.rname).rstrip(".").lower() == qname
            and QTYPE[rr.rtype] == qtype
        ]
        if matching:
            for rr in matching:
                reply.add_answer(rr)
        else:
            reply.add_auth(zone.soa_rr())
        return reply


class ControlHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ---------- GET ----------
    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/delay":
            with _state_lock:
                self._send_json(200, {"delay_seconds": _state["delay_seconds"]})
        elif path == "/stats":
            with _state_lock:
                self._send_json(200, dict(_state, upstream_id=UPSTREAM_ID, role=ROLE))
        elif path in (
            "/zone/status", "/zone", "/api/zone/status",
            "/secondary/status", "/axfr/status", "/replica/status",
        ):
            self._zone_status()
        elif path in (
            "/zone/query", "/zone/lookup", "/query",
            "/secondary/query", "/zone/a",
        ):
            from urllib.parse import parse_qs, urlparse

            qs = parse_qs(urlparse(self.path).query)
            name = (qs.get("name") or qs.get("domain") or [""])[0]
            self._zone_query(name)
        elif path in (
            "/zone/refresh", "/refresh", "/axfr/refresh",
            "/secondary/refresh", "/zone/reload", "/reload", "/sync",
        ):
            # 也允许 GET 触发，方便值班员 / 简单探针
            self._zone_refresh()
        else:
            self._send_json(404, {"error": "not found", "role": ROLE})

    # ---------- POST ----------
    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/delay":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length) or b"{}")
                delay = float(data["delay_seconds"])
                if delay < 0 or delay > 30:
                    raise ValueError("delay_seconds 需在 0~30 秒之间")
            except (ValueError, TypeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": f"请求参数错误: {exc}"})
                return
            with _state_lock:
                _state["delay_seconds"] = delay
            self._send_json(200, {"delay_seconds": delay})
        elif path == "/reset":
            with _state_lock:
                _state["queries"] = 0
            self._send_json(200, {"ok": True})
        elif path in (
            "/zone/refresh", "/refresh", "/zone/sync",
            "/axfr", "/axfr/refresh", "/secondary/refresh",
            "/zone/reload", "/reload", "/sync",
        ):
            self._zone_refresh()
        else:
            self._send_json(404, {"error": "not found", "role": ROLE})

    # ---------- zone 控制 ----------
    def _zone_status(self) -> None:
        if ROLE == "secondary" and ZONE_MANAGER is not None:
            self._send_json(200, ZONE_MANAGER.status())
        elif ROLE == "primary":
            try:
                zone = read_zone_file(ZONE_FILE_ACTIVE)
                self._send_json(200, {
                    "role": "primary",
                    "zone_file": ZONE_FILE_ACTIVE,
                    "zone": zone.origin,
                    "serial": zone.serial,
                    "a_records": zone.a_records(),
                })
            except Exception as exc:
                self._send_json(500, {"role": "primary", "zone_file": ZONE_FILE_ACTIVE,
                                      "error": str(exc)})
        else:
            self._send_json(200, {"role": ROLE, "zone_enabled": False})

    def _zone_refresh(self) -> None:
        if ZONE_MANAGER is None:
            self._send_json(409, {"ok": False, "error": f"当前角色 {ROLE!r} 不是备上游"})
            return
        # ThreadingHTTPServer：阻塞刷新不影响其他控制 / DNS 请求；
        # 并发调用即“可重叠刷新”，由 SecondaryZone 保证启用顺序语义。
        # 传送 / 校验失败属于“一次刷新的结果”，用 200 + ok:false 表达，
        # 与 Web 侧 /api/resolve、/api/zone/refresh 的约定保持一致。
        result = ZONE_MANAGER.refresh()
        self._send_json(200, result)

    def _zone_query(self, name: str) -> None:
        if ZONE_MANAGER is None:
            self._send_json(409, {"error": f"当前角色 {ROLE!r} 没有在用区"})
            return
        self._send_json(200, ZONE_MANAGER.lookup_a(name))

    def log_message(self, fmt, *args) -> None:  # 安静一点
        pass


def _start_control_server() -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((BIND_ADDR, CONTROL_PORT), ControlHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def main() -> None:
    global ZONE_MANAGER

    httpd = _start_control_server()

    if ROLE == "primary":
        # UDP：区文件权威 + mock 兜底
        udp_server = DNSServer(PrimaryResolver(), port=DNS_PORT, address=BIND_ADDR, tcp=False)
        udp_server.start_thread()
        # TCP：AXFR 多消息传送 + 普通 TCP 查询
        axfr = AxfrTCPServer(
            BIND_ADDR, DNS_PORT, ZONE_FILE_ACTIVE,
            chunk_size=AXFR_CHUNK_SIZE,
            query_resolver=lambda req, h: PrimaryResolver().resolve(req, h),
        )
        axfr.start_thread()
        print(
            f"[{UPSTREAM_ID}] PRIMARY DNS udp+tcp://{BIND_ADDR}:{DNS_PORT} "
            f"AXFR zone={ZONE_NAME} file={ZONE_FILE_ACTIVE} "
            f"chunk={AXFR_CHUNK_SIZE}RR/msg, control :{CONTROL_PORT}",
            flush=True,
        )
    elif ROLE == "secondary":
        ZONE_MANAGER = SecondaryZone(
            zone=ZONE_NAME,
            primary_host=PRIMARY_HOST,
            primary_port=PRIMARY_DNS_PORT,
        )
        svc = SecondaryDnsService(
            ZONE_MANAGER, BIND_ADDR, DNS_PORT,
            fallback=lambda req, h: MockResolver().resolve(req, h),
        )
        svc.start()
        print(
            f"[{UPSTREAM_ID}] SECONDARY DNS udp+tcp://{BIND_ADDR}:{DNS_PORT} "
            f"zone={ZONE_NAME} primary={PRIMARY_HOST}:{PRIMARY_DNS_PORT}, "
            f"control :{CONTROL_PORT}",
            flush=True,
        )
    else:
        dns_server = DNSServer(
            MockResolver(), port=DNS_PORT, address=BIND_ADDR, tcp=False
        )
        dns_server.start_thread()
        print(
            f"[{UPSTREAM_ID}] mock DNS on udp://{BIND_ADDR}:{DNS_PORT}, "
            f"control on http://{BIND_ADDR}:{CONTROL_PORT}",
            flush=True,
        )

    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
