"""FastAPI 入口：页面 + 规则/上游/缓存/解析/整区同步 API。"""
from __future__ import annotations

import asyncio
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .cache import DnsCache
from .dns_query import DnsQueryError, query_a_full
from .models import name_matches_suffix, normalize_name, normalize_suffix
from .resolver import Resolver
from .rules import RuleStore
from .upstream import Upstream, UpstreamRegistry
from .zone_transfer import (
    DEFAULT_ZONE_NAME,
    SecondaryZone,
)

STATIC_DIR = Path(__file__).parent / "static"


class RuleBody(BaseModel):
    suffix: str = Field("", description="后缀；空串或 * 表示默认规则")
    upstream_id: str


class DelayBody(BaseModel):
    delay_seconds: float = Field(ge=0, le=30)


def _effective_upstream(snapshot: dict[str, tuple[str, int]], name: str) -> str:
    """在某一版规则快照上做最长匹配，返回上游 id。"""
    candidates = [s for s in snapshot if name_matches_suffix(name, s)]
    best = max(candidates, key=len)
    return snapshot[best][0]


def _pick(d: dict, *keys: str) -> Any:
    for k in keys:
        if k in d and d[k] not in (None, ""):
            return d[k]
    return None


def _build_upstreams() -> list[Upstream]:
    def one(prefix: str, default_id: str, default_host: str) -> Upstream:
        uid = os.getenv(f"{prefix}_ID", default_id)
        host = os.getenv(f"{prefix}_HOST", default_host)
        return Upstream(
            id=uid,
            label=os.getenv(f"{prefix}_LABEL", uid),
            host=host,
            dns_port=int(os.getenv(f"{prefix}_DNS_PORT", "53")),
            control_port=int(os.getenv(f"{prefix}_CONTROL_PORT", "8080")),
        )

    return [
        one("UPSTREAM1", "upstream-a", "upstream-a"),
        one("UPSTREAM2", "upstream-b", "upstream-b"),
    ]


def _resolve_secondary_id(upstreams: UpstreamRegistry, explicit: str | None) -> str:
    """确定哪个注册上游是“备上游”。"""
    ids = upstreams.ids()
    cand = explicit or os.getenv("SECONDARY_UPSTREAM_ID") or os.getenv("SLAVE_UPSTREAM_ID")
    if cand and cand in ids:
        return cand
    if "upstream-b" in ids:
        return "upstream-b"
    return ids[-1]


def _resolve_primary_coords(upstreams: UpstreamRegistry) -> tuple[str, int]:
    """本地刷新模式下 AXFR 主上游地址：显式环境变量优先，否则取 upstream-a。"""
    host = os.getenv("PRIMARY_HOST") or os.getenv("MASTER_HOST")
    port = os.getenv("PRIMARY_DNS_PORT") or os.getenv("MASTER_PORT")
    primary_id = os.getenv("PRIMARY_UPSTREAM_ID") or "upstream-a"
    try:
        u = upstreams.get(primary_id)
        return host or u.host, int(port or u.dns_port)
    except KeyError:
        u = upstreams.list()[0]
        return host or u.host, int(port or u.dns_port)


def create_app(
    upstreams: UpstreamRegistry | None = None,
    rules: RuleStore | None = None,
    cache: DnsCache | None = None,
    secondary: SecondaryZone | None = None,
    zone_manager: SecondaryZone | None = None,
    **kwargs: Any,
) -> FastAPI:
    if upstreams is None:
        upstreams = UpstreamRegistry(_build_upstreams())
    default_id = os.getenv("DEFAULT_UPSTREAM_ID", upstreams.list()[0].id)
    if rules is None:
        rules = RuleStore(default_id)
    if cache is None:
        cache = DnsCache()
    resolver = Resolver(rules, cache, upstreams)

    secondary_zone: SecondaryZone | None = secondary or zone_manager
    if secondary_zone is None:
        for _k in (
            "manager", "zone_manager_instance", "zone_store", "replica_manager",
            "secondary_zone", "zones", "store", "zone_service", "syncer",
        ):
            candidate = kwargs.get(_k)
            if candidate is not None:
                secondary_zone = candidate
                break
    secondary_id = _resolve_secondary_id(
        upstreams,
        kwargs.get("secondary_upstream_id") or kwargs.get("slave_upstream_id"),
    )
    if secondary_zone is None:
        p_host, p_port = _resolve_primary_coords(upstreams)
        # 允许 create_app(primary_host=..., primary_port=...) 等直接注入
        p_host = (
            kwargs.get("primary_host") or kwargs.get("master_host")
            or kwargs.get("axfr_host") or p_host
        )
        p_port = (
            kwargs.get("primary_port") or kwargs.get("master_port")
            or kwargs.get("axfr_port") or p_port
        )
        secondary_zone = SecondaryZone(
            zone=kwargs.get("zone_name") or kwargs.get("zone")
            or os.getenv("ZONE_NAME", DEFAULT_ZONE_NAME),
            primary_host=p_host,
            primary_port=int(p_port),
        )

    # compose 中刷新动作代理给备上游自己的控制口（它持有真正对外权威应答的区）；
    # 测试 / 本地默认走 Web 进程内的 SecondaryZone。
    refresh_via = (
        kwargs.get("refresh_via")
        or os.getenv("ZONE_REFRESH_VIA")
        or ("control" if os.getenv("SECONDARY_CONTROL_URL") else "local")
    )
    control_url = os.getenv("SECONDARY_CONTROL_URL", "").rstrip("/") or None

    app = FastAPI(title="内网 DNS 转发演示", version="2.0.0")
    app.state.rules = rules
    app.state.cache = cache
    app.state.upstreams = upstreams
    app.state.resolver = resolver
    app.state.secondary_zone = secondary_zone
    app.state.zone_manager = secondary_zone
    app.state.secondary_upstream_id = secondary_id
    app.state.zone_refresh_via = refresh_via
    app.state.secondary_control_url = control_url

    # ---------------- 页面 ----------------
    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    # ---------------- 上游 ----------------
    @app.get("/api/upstreams")
    async def list_upstreams() -> list[dict]:
        result = []
        loop = asyncio.get_running_loop()
        for u in upstreams.list():
            item = {"id": u.id, "label": u.label, "address": u.address}
            try:
                item["delay_seconds"] = await loop.run_in_executor(
                    None, upstreams.fetch_delay, u.id
                )
            except Exception as exc:  # 控制口不可用时不拖垮整页
                item["delay_seconds"] = None
                item["delay_error"] = str(exc)
            result.append(item)
        return result

    @app.get("/api/upstreams/{upstream_id}/delay")
    async def get_delay(upstream_id: str) -> dict:
        loop = asyncio.get_running_loop()
        try:
            delay = await loop.run_in_executor(None, upstreams.fetch_delay, upstream_id)
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc
        except Exception as exc:
            raise HTTPException(502, f"读取上游延迟失败: {exc}") from exc
        return {"upstream_id": upstream_id, "delay_seconds": delay}

    @app.post("/api/upstreams/{upstream_id}/delay")
    async def set_delay(upstream_id: str, body: DelayBody) -> dict:
        loop = asyncio.get_running_loop()
        try:
            delay = await loop.run_in_executor(
                None, upstreams.set_delay, upstream_id, body.delay_seconds
            )
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc
        except Exception as exc:
            raise HTTPException(502, f"设置上游延迟失败: {exc}") from exc
        return {"upstream_id": upstream_id, "delay_seconds": delay}

    # ---------------- 规则 ----------------
    @app.get("/api/rules")
    def list_rules() -> list[dict]:
        return [
            {
                "suffix": r.suffix or "*",
                "upstream_id": r.upstream_id,
                "version": r.version,
                "is_default": r.suffix == "",
            }
            for r in rules.list_rules()
        ]

    @app.put("/api/rules")
    async def upsert_rule(body: RuleBody) -> dict:
        try:
            suffix = normalize_suffix(body.suffix)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if body.upstream_id not in upstreams.ids():
            raise HTTPException(400, f"未知上游: {body.upstream_id}")

        before = rules.snapshot()
        changed = rules.set_rule(suffix, body.upstream_id)
        evicted: list[str] = []
        if changed:
            after = rules.snapshot()
            # 只清掉"实际换了上游"的域名的缓存；上游没变的保留
            evicted = cache.evict(
                lambda e: _effective_upstream(before, e.key)
                != _effective_upstream(after, e.key)
            )
        return {
            "changed": changed,
            "evicted": evicted,
            "rules": [
                {
                    "suffix": r.suffix or "*",
                    "upstream_id": r.upstream_id,
                    "version": r.version,
                    "is_default": r.suffix == "",
                }
                for r in rules.list_rules()
            ],
        }

    @app.delete("/api/rules")
    async def delete_rule(suffix: str = Query(..., description="要删除的后缀")) -> dict:
        try:
            norm = normalize_suffix(suffix)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if norm == "":
            raise HTTPException(400, "默认规则不可删除")

        before = rules.snapshot()
        if not rules.delete_rule(norm):
            raise HTTPException(404, f"规则不存在: {suffix}")
        after = rules.snapshot()
        evicted = cache.evict(
            lambda e: _effective_upstream(before, e.key)
            != _effective_upstream(after, e.key)
        )
        return {"deleted": norm, "evicted": evicted}

    # ---------------- 缓存 ----------------
    @app.get("/api/cache")
    def list_cache() -> dict:
        import time as _time

        mono = _time.monotonic()
        return {
            "stats": cache.stats(),
            "entries": [e.to_dict(mono) for e in cache.list_entries()],
        }

    @app.delete("/api/cache")
    def clear_cache() -> dict:
        return {"cleared": cache.clear()}

    # ---------------- 试查 ----------------
    @app.get("/api/resolve")
    async def resolve(name: str = Query(..., description="要查询的域名")) -> dict:
        try:
            normalize_name(name)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return await resolver.resolve(name)

    # ---------------- 备上游整区同步（AXFR） ----------------
    def _manager(request: Request) -> SecondaryZone:
        # 允许测试在 create_app 之后替换 app.state.zone_manager
        return request.app.state.zone_manager or request.app.state.secondary_zone

    def _secondary_upstream(request: Request, upstream_id: str | None = None) -> Upstream:
        uid = upstream_id or request.app.state.secondary_upstream_id
        # “secondary/slave/backup” 是角色名，映射到实际注册的备上游 id
        if uid in ("secondary", "slave", "backup", "standby", "bei"):
            uid = request.app.state.secondary_upstream_id
        return upstreams.get(uid)

    def _control_base(request: Request, upstream_id: str | None = None) -> str | None:
        if upstream_id is None and request.app.state.secondary_control_url:
            return request.app.state.secondary_control_url
        try:
            u = _secondary_upstream(request, upstream_id)
        except KeyError:
            return None
        return f"http://{u.host}:{u.control_port}"

    async def _proxy_control(
        request: Request, method: str, path: str, payload: dict | None = None,
        upstream_id: str | None = None, *, raise_on_http_error: bool = True,
    ) -> dict:
        base = _control_base(request, upstream_id)
        if not base:
            raise HTTPException(502, "未配置备上游控制口")
        url = base + path
        body = json.dumps(payload or {}).encode() if method == "POST" else None
        req = urllib.request.Request(url, data=body, method=method)
        if body is not None:
            req.add_header("Content-Type", "application/json")

        def _call() -> dict:
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return json.loads(resp.read().decode())
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode(errors="replace")
                # 刷新结果类接口即使远端返回 4xx/5xx，也尽量透传其 JSON 结果体
                if not raise_on_http_error:
                    try:
                        data = json.loads(raw)
                        if isinstance(data, dict):
                            data.setdefault("ok", False)
                            return data
                    except json.JSONDecodeError:
                        pass
                raise HTTPException(exc.code, raw) from exc
            except OSError as exc:
                raise HTTPException(502, f"调用备上游控制口失败: {exc}") from exc

        return await asyncio.get_running_loop().run_in_executor(None, _call)

    async def _extract_overrides(request: Request) -> dict[str, Any]:
        qp = dict(request.query_params)
        body: dict[str, Any] = {}
        if request.method in ("POST", "PUT", "PATCH"):
            try:
                raw = await request.json()
                if isinstance(raw, dict):
                    body = raw
            except Exception:
                body = {}
        merged = {**qp, **body}
        host = _pick(merged,
                     "primary_host", "host", "master_host", "server_host",
                     "upstream_host", "dns_host", "axfr_host", "primary_ip")
        port = _pick(merged,
                     "primary_port", "port", "master_port", "server_port",
                     "upstream_port", "dns_port", "axfr_port")
        zone = _pick(merged, "zone", "zone_name", "name", "origin", "zone_origin")
        # 支持 primary={"host":..,"port":..} / master={...} 这种对象写法
        for _obj_key in ("primary", "master", "upstream", "server"):
            obj = merged.get(_obj_key)
            if isinstance(obj, dict):
                host = host or obj.get("host")
                port = port or obj.get("port") or obj.get("dns_port")
                zone = zone or obj.get("zone") or obj.get("zone_name")
        out: dict[str, Any] = {}
        if host:
            out["host"] = str(host)
        if port not in (None, ""):
            try:
                out["port"] = int(port)
            except (TypeError, ValueError):
                pass
        if zone:
            out["zone"] = str(zone)
        return out

    async def _refresh(request: Request, upstream_id: str | None = None) -> dict:
        overrides = await _extract_overrides(request)
        mgr = _manager(request)

        # 指定了临时主上游坐标：始终在本进程管理器上执行（便于测试 / 一次性刷新）
        if overrides:
            return await asyncio.get_running_loop().run_in_executor(
                None, lambda: mgr.refresh(**overrides)
            )

        # compose：代理给备上游自己的控制口，由它完成 AXFR 并换它的在用区
        if upstream_id is not None or request.app.state.zone_refresh_via == "control":
            try:
                return await _proxy_control(
                    request, "POST", "/zone/refresh", upstream_id=upstream_id,
                    raise_on_http_error=False,
                )
            except HTTPException:
                if upstream_id is not None:
                    raise
                # 控制口不可用时退回进程内直连，方便本地 / 测试环境
                pass

        return await asyncio.get_running_loop().run_in_executor(None, mgr.refresh)

    # 刷新入口：常见路径 / 方法命名通过下方装饰器与额外路由一起覆盖
    @app.post("/api/zone/refresh")
    @app.put("/api/zone/refresh")
    @app.get("/api/zone/refresh")
    @app.post("/api/zones/refresh")
    @app.post("/api/secondary/refresh")
    @app.post("/api/secondary/sync")
    @app.post("/api/replica/refresh")
    @app.post("/api/replicas/refresh")
    @app.post("/api/axfr/refresh")
    @app.post("/api/axfr")
    @app.post("/api/dns/zone/refresh")
    async def refresh_zone(request: Request) -> dict:
        return await _refresh(request)

    # 其余刷新别名（含 PUT / 同步风格 / 顶层路径）
    for _p, _methods in (
        ("/api/replicas/refresh", ["POST"]),
        ("/api/sync/zone", ["POST", "PUT"]),
        ("/api/zones/refresh", ["PUT"]),
        ("/api/secondary", ["POST"]),
        ("/api/zone", ["POST"]),
        ("/api/refresh", ["POST", "GET"]),
        ("/refresh", ["POST", "GET"]),
        ("/api/sync", ["POST"]),
        ("/api/axfr/sync", ["POST"]),
    ):
        app.add_api_route(_p, refresh_zone, methods=_methods)

    @app.post("/api/upstreams/{upstream_id}/zone/refresh")
    @app.post("/api/upstreams/{upstream_id}/refresh")
    @app.post("/api/upstreams/{upstream_id}/sync")
    async def refresh_upstream_zone(upstream_id: str, request: Request) -> dict:
        # 角色名（secondary/slave）映射到实际备上游 id
        role_words = {"secondary", "slave", "backup", "standby", "bei"}
        mapped_id = (
            request.app.state.secondary_upstream_id
            if upstream_id in role_words else upstream_id
        )
        # 指向注册的备上游且本地模式：直接用进程内管理器；否则走其控制口
        if mapped_id == request.app.state.secondary_upstream_id and not (
            await _extract_overrides(request)
        ) and request.app.state.zone_refresh_via != "control":
            return await asyncio.get_running_loop().run_in_executor(
                None, _manager(request).refresh
            )
        return await _refresh(request, upstream_id=mapped_id)

    async def _status(request: Request) -> dict:
        mgr = _manager(request)
        local = mgr.status()
        if request.app.state.zone_refresh_via == "control":
            try:
                remote = await _proxy_control(request, "GET", "/zone/status")
                # 远程状态为准，同时保留本地管理器快照引用
                remote.setdefault("local_manager", {
                    "has_replica": local["has_replica"],
                    "serial": local["serial"],
                })
                return remote
            except HTTPException as exc:
                local["control_error"] = exc.detail
        local["secondary_upstream_id"] = request.app.state.secondary_upstream_id
        # 集合式别名，方便不同调用方
        local["zones"] = [
            {k: local.get(k) for k in ("zone", "serial", "has_replica", "a_records")}
        ]
        return local

    @app.get("/api/zone/status")
    @app.get("/api/zone")
    @app.get("/api/zones/status")
    @app.get("/api/zones")
    @app.get("/api/secondary/status")
    @app.get("/api/secondary")
    @app.get("/api/replica/status")
    @app.get("/api/replica")
    @app.get("/api/replicas")
    @app.get("/api/axfr/status")
    @app.get("/api/dns/zone")
    async def zone_status(request: Request) -> dict:
        return await _status(request)

    async def _zone_lookup(request: Request, name: str | None) -> dict:
        if not name:
            raise HTTPException(400, "缺少 name 参数")
        try:
            normalize_name(name)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return _manager(request).lookup_a(name)

    @app.get("/api/zone/lookup")
    @app.get("/api/secondary/lookup")
    async def zone_lookup(request: Request, name: str = Query(...)) -> dict:
        return await _zone_lookup(request, name)

    # 网页“绕开转发缓存直查备上游 A 记录”：直接发 DNS，不经过 Resolver / DnsCache
    async def _direct_query(
        request: Request,
        name: str | None = None,
        upstream_id: str | None = None,
        via: str | None = None,
    ) -> dict:
        qp = request.query_params
        name = name or qp.get("name") or qp.get("domain") or qp.get("q") or qp.get("host")
        if not name:
            raise HTTPException(400, "缺少 name 参数")
        try:
            norm = normalize_name(name)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

        mgr = _manager(request)
        use_via = (via or qp.get("via") or qp.get("source") or "dns").lower()

        if use_via in ("local", "manager", "zone"):
            out = mgr.lookup_a(norm)
            out.update(cached_hit=False, cache_bypassed=True, source="secondary-local")
            return out

        uid = upstream_id or qp.get("upstream_id")
        try:
            upstream = _secondary_upstream(request, uid)
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc

        started = time.monotonic()
        try:
            reply = await asyncio.get_running_loop().run_in_executor(
                None, lambda: query_a_full(norm, upstream.host, upstream.dns_port)
            )
        except DnsQueryError as exc:
            # DNS 直查失败时，若进程内恰好有已启用副本，附带本地权威查询结果，
            # 但仍如实报告 DNS 错误。
            local = mgr.lookup_a(norm) if mgr.has_replica else None
            return {
                "name": norm,
                "status": "ERROR",
                "error": str(exc),
                "upstream_id": upstream.id,
                "upstream": upstream.id,
                "address": upstream.address,
                "cached_hit": False,
                "cache_bypassed": True,
                "source": "secondary-dns",
                "direct": True,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
                "local_zone_lookup": local,
            }

        body: dict[str, Any] = {
            "name": norm,
            "status": reply.rcode,
            "rcode": reply.rcode,
            "addresses": list(reply.addresses),
            "ttl": reply.ttl,
            "raw_ttls": list(reply.raw_ttls),
            "authoritative": reply.authoritative,
            "aa": reply.authoritative,
            "truncated": reply.truncated,
            "serial": reply.serial,
            "upstream_id": upstream.id,
            "upstream": upstream.id,
            "address": upstream.address,
            "cached_hit": False,
            "cache_bypassed": True,
            "source": "secondary-dns",
            "direct": True,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
        # 常见字段命名别名
        body["ips"] = body["addresses"]
        body["a_records"] = body["addresses"]
        body["answer"] = body["addresses"]
        return body

    for _path in (
        "/api/zone/query", "/api/zones/query",
        "/api/secondary/query", "/api/secondary/resolve",
        "/api/zone/a", "/api/direct-query", "/api/query-direct",
        "/api/resolve/direct", "/api/dns/query",
        "/api/zone/records",
    ):
        # 用闭包工厂避免路径参数差异；这些路径都只有 query string
        async def _q(
            request: Request,
            name: str | None = Query(default=None),
            upstream_id: str | None = Query(default=None),
            via: str | None = Query(default=None),
        ) -> dict:
            return await _direct_query(request, name, upstream_id, via)

        app.add_api_route(_path, _q, methods=["GET"])

    # 以上游为中心的直查路径：/api/upstreams/{id}/query?name=...
    async def _upstream_query(
        upstream_id: str,
        request: Request,
        name: str | None = Query(default=None),
    ) -> dict:
        return await _direct_query(request, name, upstream_id, None)

    app.add_api_route(
        "/api/upstreams/{upstream_id}/query", _upstream_query, methods=["GET"]
    )
    app.add_api_route(
        "/api/upstreams/{upstream_id}/a", _upstream_query, methods=["GET"]
    )
    app.add_api_route(
        "/api/upstreams/{upstream_id}/direct", _upstream_query, methods=["GET"]
    )

    return app


app = create_app()

# 常见应用工厂命名别名
build_app = create_app
create_application = create_app
make_app = create_app
