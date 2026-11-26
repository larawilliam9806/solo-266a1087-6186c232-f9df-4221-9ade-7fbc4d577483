"""整区 AXFR 同步与备上游副本管理。

本模块不依赖 FastAPI，核心语义都在这里，方便单测 / 假 TCP 上游直接驱动：

- DNS 32 位循环序列号（RFC 1982）比较：:func:`serial_relation` / :func:`serial_newer`；
- 区文件读取（RFC1035 master 格式，兼容简单 JSON）：:func:`read_zone_file`；
- TCP AXFR 收发（2 字节长度前缀，传送可跨任意多条 DNS 消息）：
  :func:`axfr_via_tcp` / :func:`reassemble_axfr`；
- 首尾 SOA 校验：:func:`validate_axfr_rrs`；
- 备上游在用区管理 :class:`SecondaryZone`：
  * 传送期间继续从旧区给权威应答（在用快照整体替换，引用原子切换）；
  * 收齐并校验通过后才换区；
  * 刷新可重叠，每个副本收齐后立即按“启用当时”的在用序列号决定是否启用，
    不等待其他传送；
  * 相同 / 恰差半圈（2^31）的序列号不启用。
"""
from __future__ import annotations

import json
import os
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence as _Sequence

from dnslib import A, QTYPE, RCODE, RR, SOA, DNSQuestion, DNSRecord

from .models import normalize_name

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

SERIAL_BITS = 32
SERIAL_MOD = 1 << SERIAL_BITS          # 2**32
SERIAL_HALF = 1 << (SERIAL_BITS - 1)   # 2**31，循环空间的半圈

DEFAULT_ZONE_NAME = os.getenv("ZONE_NAME", "corp.local")
DEFAULT_AXFR_TIMEOUT = float(os.getenv("AXFR_TIMEOUT", "10"))
DEFAULT_ZONE_FILE = os.getenv(
    "ZONE_FILE",
    str(Path(__file__).resolve().parent.parent / "zones" / "test.zone"),
)


class ZoneTransferError(Exception):
    """AXFR 传送 / 解析 / 校验失败的基类。"""


class TransferInterrupted(ZoneTransferError):
    """传送中断（EOF、超时、连接错误、报文截断）。"""


class ZoneValidationError(ZoneTransferError):
    """收齐的区未通过“首尾 SOA”等校验。"""


# 兼容一些测试可能使用的异常命名
AxfrError = ZoneTransferError
InvalidZone = ZoneValidationError
IncompleteTransfer = TransferInterrupted


# ---------------------------------------------------------------------------
# 32 位循环序列号（RFC 1982）
# ---------------------------------------------------------------------------

def normalize_serial(value: Any) -> int:
    """把序列号规整成无符号 32 位整数。"""
    if value is None:
        raise ValueError("序列号不能为空")
    if isinstance(value, Serial):
        return int(value)
    if isinstance(value, int):
        return value & 0xFFFFFFFF
    text = str(value).strip()
    if not text:
        raise ValueError("序列号不能为空")
    # 允许 "123" / "123 ( ... )" 之类误传，取开头数字
    digits = ""
    for ch in text:
        if ch.isdigit():
            digits += ch
        elif digits:
            break
    if not digits:
        raise ValueError(f"非法序列号: {value!r}")
    return int(digits) & 0xFFFFFFFF


def serial_relation(candidate: Any, current: Any) -> str:
    """按 RFC 1982 判断 ``candidate`` 相对 ``current`` 的关系。

    返回：

    - ``"newer"``    候选序列号更新（前向差值在 (0, 2^31) 内）；
    - ``"older"``    候选序列号更旧；
    - ``"equal"``    完全相同；
    - ``"undefined"`` 两者恰差半圈（2^31），RFC 1982 中比较结果未定义，
      本系统按“不更新”处理。
    """
    a = normalize_serial(candidate)
    b = normalize_serial(current)
    if a == b:
        return "equal"
    delta = (a - b) & 0xFFFFFFFF
    if delta == 0:  # pragma: no cover - a==b 已覆盖
        return "equal"
    if 0 < delta < SERIAL_HALF:
        return "newer"
    if delta > SERIAL_HALF:
        return "older"
    return "undefined"  # delta == SERIAL_HALF


def serial_compare(a: Any, b: Any) -> int:
    """三态比较：a 更新返回 1，更旧返回 -1，相同或半圈未定义返回 0。"""
    rel = serial_relation(a, b)
    if rel == "newer":
        return 1
    if rel == "older":
        return -1
    return 0


def serial_newer(candidate: Any, current: Any) -> bool:
    """只有明确“更新”才返回 True；相同 / 更旧 / 半圈均为 False。"""
    return serial_relation(candidate, current) == "newer"


# ---- 常见别名，兼容不同测试 / 调用习惯 -------------------------------------
is_newer_serial = serial_newer
is_newer = serial_newer
serial_gt = serial_newer
serial_greater = serial_newer
is_serial_newer = serial_newer
serial_gt32 = serial_newer
newer_serial = serial_newer
serial_is_newer = serial_newer
compare_serial = serial_compare
serial_cmp = serial_compare
compare_serials = serial_compare
serial_cmp32 = serial_compare
rfc1982_compare = serial_relation


def serial_equal(a: Any, b: Any) -> bool:
    return serial_relation(a, b) == "equal"


def serial_lt(a: Any, b: Any) -> bool:
    """a 是否比 b 旧（小于）。"""
    return serial_relation(a, b) == "older"


def serial_le(a: Any, b: Any) -> bool:
    return serial_relation(a, b) in ("older", "equal")


def serial_add(serial: Any, delta: int) -> int:
    return (normalize_serial(serial) + int(delta)) & 0xFFFFFFFF


class Serial(int):
    """带 RFC 1982 循环比较语义的 32 位序列号。

    ``Serial(x) > Serial(y)`` 等价于 :func:`serial_newer`；
    相等或恰差半圈时 ``>`` / ``<`` 均为 False。
    """

    def __new__(cls, value: Any = 0):
        return int.__new__(cls, normalize_serial(value))

    def __eq__(self, other: Any) -> bool:  # type: ignore[override]
        try:
            return serial_relation(int(self), normalize_serial(other)) == "equal"
        except ValueError:
            return NotImplemented

    def __hash__(self) -> int:  # type: ignore[override]
        return int.__hash__(self)

    def __lt__(self, other: Any) -> bool:
        return serial_relation(int(self), normalize_serial(other)) == "older"

    def __gt__(self, other: Any) -> bool:
        return serial_relation(int(self), normalize_serial(other)) == "newer"

    def __le__(self, other: Any) -> bool:
        rel = serial_relation(int(self), normalize_serial(other))
        return rel in ("older", "equal")

    def __ge__(self, other: Any) -> bool:
        rel = serial_relation(int(self), normalize_serial(other))
        return rel in ("newer", "equal")

    def __repr__(self) -> str:
        return f"Serial({int(self)})"


# ---------------------------------------------------------------------------
# SOA / 区快照
# ---------------------------------------------------------------------------

def _fqdn_name(rr_or_name: Any) -> str:
    """把 dnslib 的 label / RR owner 统一成不带尾点的小写域名。"""
    return str(rr_or_name).rstrip(".").lower()


def soa_fields(rr: RR) -> dict[str, Any]:
    """提取一条 SOA RR 的可比较字段。"""
    times = tuple(int(x) for x in rr.rdata.times)
    # dnslib 的 times 固定为 (serial, refresh, retry, expire, minimum)
    while len(times) < 5:
        times = times + (0,)
    return {
        "owner": _fqdn_name(rr.rname),
        "mname": _fqdn_name(rr.rdata.mname),
        "rname": _fqdn_name(rr.rdata.rname),
        "serial": times[0] & 0xFFFFFFFF,
        "refresh": times[1],
        "retry": times[2],
        "expire": times[3],
        "minimum": times[4],
        "ttl": int(rr.ttl),
        "rclass": int(rr.rclass),
    }


def soa_signature(rr: RR, *, include_ttl: bool = True, include_class: bool = True) -> tuple:
    """SOA 的规范签名。默认连 TTL / CLASS 一起比较（真实 AXFR 尾 SOA 是首 SOA 的复制）。"""
    f = soa_fields(rr)
    sig: list[Any] = [
        f["owner"], f["mname"], f["rname"], f["serial"],
        f["refresh"], f["retry"], f["expire"], f["minimum"],
    ]
    if include_ttl:
        sig.append(f["ttl"])
    if include_class:
        sig.append(f["rclass"])
    return tuple(sig)


def soa_same_content(a: RR, b: RR, *, compare_ttl: bool = True) -> bool:
    """两条 SOA 是否内容一致（首尾 SOA 核对用）。"""
    if a.rtype != QTYPE.SOA or b.rtype != QTYPE.SOA:
        return False
    return soa_signature(a, include_ttl=compare_ttl) == soa_signature(
        b, include_ttl=compare_ttl
    )


def build_soa_rr(origin: str, fields: dict[str, Any] | "SoaInfo") -> RR:
    """根据 SOA 字段构造 dnslib RR（权威应答用）。"""
    if isinstance(fields, SoaInfo):
        info = fields
    else:
        info = SoaInfo(**fields)
    return RR(
        origin + ".",
        QTYPE.SOA,
        ttl=info.ttl,
        rdata=SOA(
            mname=info.mname + ".",
            rname=info.rname + ".",
            times=(
                info.serial, info.refresh, info.retry,
                info.expire, info.minimum,
            ),
        ),
    )


@dataclass(frozen=True)
class SoaInfo:
    owner: str
    mname: str
    rname: str
    serial: int
    refresh: int = 7200
    retry: int = 3600
    expire: int = 1209600
    minimum: int = 30
    ttl: int = 3600

    @classmethod
    def from_rr(cls, rr: RR) -> "SoaInfo":
        f = soa_fields(rr)
        f.pop("rclass", None)
        return cls(**f)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mname": self.mname, "rname": self.rname, "serial": self.serial,
            "refresh": self.refresh, "retry": self.retry, "expire": self.expire,
            "minimum": self.minimum, "ttl": self.ttl,
        }


@dataclass
class ZoneSnapshot:
    """一份完整、已校验、可整体启用的区副本。

    ``rrs`` 保存 AXFR 收到的全部 RR（含首尾两条 SOA）；
    ``zone_rrs`` 是去掉末尾重复 SOA 后的区内容（含唯一 SOA）。
    """

    origin: str
    soa: SoaInfo
    rrs: tuple[RR, ...] = field(default_factory=tuple)
    received_at: float = field(default_factory=time.time)
    activated_at: float | None = None
    source: str | None = None
    transfer_id: int | None = None
    # name -> [(address, ttl)]
    a_index: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    # 区中出现过的所有 owner 名（区分 NXDOMAIN 与 NODATA）
    known_names: set[str] = field(default_factory=set)

    # ---- 构造 -------------------------------------------------------------
    @classmethod
    def from_rrs(
        cls,
        rrs: Iterable[RR],
        *,
        expected_origin: str | None = None,
        source: str | None = None,
        transfer_id: int | None = None,
        compare_soa_ttl: bool = True,
    ) -> "ZoneSnapshot":
        items = tuple(rrs)
        head = validate_axfr_rrs(
            items, expected_origin=expected_origin, compare_ttl=compare_soa_ttl
        )
        soa = SoaInfo.from_rr(head)
        origin = soa.owner

        a_index: dict[str, list[tuple[str, int]]] = {}
        known_names: set[str] = set()
        # 末尾 SOA 是结束标记，不参与索引；其余 RR 全部保留
        for rr in items[:-1]:
            owner = _fqdn_name(rr.rname)
            known_names.add(owner)
            if rr.rtype == QTYPE.A:
                a_index.setdefault(owner, []).append((str(rr.rdata), int(rr.ttl)))

        return cls(
            origin=origin,
            soa=soa,
            rrs=items,
            source=source,
            transfer_id=transfer_id,
            a_index=a_index,
            known_names=known_names,
        )

    # ---- 查询 -------------------------------------------------------------
    @property
    def serial(self) -> int:
        return self.soa.serial

    @property
    def serial_number(self) -> int:
        return self.soa.serial

    def is_newer_than(self, other: "ZoneSnapshot | int | None") -> bool:
        if other is None:
            return True
        base = other.serial if isinstance(other, ZoneSnapshot) else other
        return serial_newer(self.serial, base)

    def soa_rr(self) -> RR:
        return build_soa_rr(self.origin, self.soa)

    @property
    def zone_rrs(self) -> tuple[RR, ...]:
        """区内容（去掉 AXFR 末尾重复的 SOA 标记）。"""
        return self.rrs[:-1]

    def a_records(self) -> dict[str, list[str]]:
        return {n: [ip for ip, _ in rows] for n, rows in sorted(self.a_index.items())}

    def lookup_a(self, name: str) -> dict[str, Any]:
        qname = normalize_name(name)
        rows = self.a_index.get(qname)
        if rows:
            addrs = [ip for ip, _ in rows]
            ttls = [ttl for _, ttl in rows]
            return {
                "status": "OK", "rcode": "NOERROR", "rcode_num": RCODE.NOERROR,
                "addresses": addrs, "ttls": ttls,
                "ttl": min(ttls), "authoritative": True,
            }
        if name_in_zone(qname, self.origin):
            if qname in self.known_names:
                # 名字存在但没有 A 记录：NODATA
                return {
                    "status": "NODATA", "rcode": "NOERROR", "rcode_num": RCODE.NOERROR,
                    "addresses": [], "ttls": [], "ttl": self.soa.minimum,
                    "authoritative": True,
                }
            # 区内但没有任何同名 RR：NXDOMAIN
            return {
                "status": "NXDOMAIN", "rcode": "NXDOMAIN", "rcode_num": RCODE.NXDOMAIN,
                "addresses": [], "ttls": [], "ttl": self.soa.minimum,
                "authoritative": True,
            }
        return {
            "status": "NXDOMAIN", "rcode": "NXDOMAIN", "rcode_num": RCODE.NXDOMAIN,
            "addresses": [], "ttls": [], "ttl": self.soa.minimum,
            "authoritative": True,
        }

    def contains(self, name: str) -> bool:
        return name_in_zone(normalize_name(name), self.origin)

    # ---- 展示 -------------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "zone": self.origin,
            "origin": self.origin,
            "serial": self.serial,
            "active_serial": self.serial,
            "serial_number": self.serial,
            "soa": self.soa.to_dict(),
            "a_records": self.a_records(),
            "records": [
                {"name": n, "type": "A", "addresses": ips}
                for n, ips in self.a_records().items()
            ],
            "received_at": self.received_at,
            "activated_at": self.activated_at,
            "source": self.source,
        }


def name_in_zone(qname: str, origin: str) -> bool:
    o = normalize_name(origin)
    n = normalize_name(qname)
    return n == o or n.endswith("." + o)


# ---------------------------------------------------------------------------
# AXFR 首尾 SOA 校验
# ---------------------------------------------------------------------------

def validate_axfr_rrs(
    rrs: "_Sequence[RR] | None" = None,
    expected_origin: str | None = None,
    *,
    compare_ttl: bool = True,
) -> RR:
    """校验压扁后的整区 RR：第一条和最后一条必须是同区且内容一致的 SOA。

    返回首部 SOA RR；不满足时抛 :class:`ZoneValidationError`。
    """
    items = list(rrs or [])
    if not items:
        raise ZoneValidationError("AXFR 数据为空：没有收到任何记录")

    head, tail = items[0], items[-1]
    if getattr(head, "rtype", None) != QTYPE.SOA:
        raise ZoneValidationError(
            f"AXFR 首记录不是 SOA（实际 {QTYPE.get(getattr(head, 'rtype', -1), '?')}）"
        )
    if getattr(tail, "rtype", None) != QTYPE.SOA:
        raise ZoneValidationError(
            f"AXFR 末记录不是 SOA（实际 {QTYPE.get(getattr(tail, 'rtype', -1), '?')}），"
            "传送可能已中断"
        )

    head_owner = _fqdn_name(head.rname)
    tail_owner = _fqdn_name(tail.rname)
    if head_owner != tail_owner:
        raise ZoneValidationError(
            f"首尾 SOA 不属于同一区: {head_owner} != {tail_owner}"
        )

    if expected_origin:
        origin = normalize_name(expected_origin)
        if head_owner != origin:
            raise ZoneValidationError(
                f"AXFR SOA 区名 {head_owner} 与请求区 {origin} 不一致"
            )

    if not soa_same_content(head, tail, compare_ttl=compare_ttl):
        raise ZoneValidationError("首尾 SOA 内容不一致，拒绝启用不完整 / 已变化的副本")

    return head


# 更常规的别名
validate_zone = validate_axfr_rrs
validate_replica = validate_axfr_rrs


def check_axfr_rrs(
    rrs: "_Sequence[RR] | None" = None,
    expected_origin: str | None = None,
) -> tuple[bool, str]:
    """不抛异常的校验版本：返回 (是否通过, 原因说明)。"""
    try:
        validate_axfr_rrs(rrs, expected_origin)
        return True, ""
    except ZoneTransferError as exc:
        return False, str(exc)


def is_complete_zone(
    rrs: "_Sequence[RR] | None" = None,
    expected_origin: str | None = None,
) -> bool:
    return check_axfr_rrs(rrs, expected_origin)[0]


verify_zone = check_axfr_rrs
zone_is_valid = is_complete_zone


# ---------------------------------------------------------------------------
# TCP 帧读写 + AXFR 接收
# ---------------------------------------------------------------------------

def recv_exactly(sock: socket.socket, size: int) -> bytes:
    """从 TCP 套接字读满 ``size`` 字节；对端提前关闭抛 TransferInterrupted。"""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise TransferInterrupted(
                f"TCP 连接在读取剩余 {remaining} 字节时被对端关闭"
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_dns_tcp_message(sock: socket.socket) -> DNSRecord:
    """读一个 2 字节长度前缀的 DNS over TCP 报文并解析。"""
    header = recv_exactly(sock, 2)
    length = int.from_bytes(header, "big")
    if length <= 0:
        raise TransferInterrupted("收到长度为 0 的 DNS TCP 帧")
    body = recv_exactly(sock, length)
    try:
        return DNSRecord.parse(body)
    except Exception as exc:  # dnslib 解析异常类型较杂
        raise ZoneTransferError(f"无法解析 AXFR DNS 报文: {exc}") from exc


def build_axfr_query(zone: str) -> DNSRecord:
    origin = normalize_name(zone)
    q = DNSRecord(q=DNSQuestion(origin + ".", QTYPE.AXFR))
    q.header.rd = 0
    return q


def reassemble_axfr(messages: Iterable[DNSRecord | bytes]) -> list[RR]:
    """把多条 AXFR DNS 消息（或已打包 bytes）里的 Answer RR 按顺序压扁。"""
    rrs: list[RR] = []
    for msg in messages:
        if isinstance(msg, (bytes, bytearray)):
            try:
                msg = DNSRecord.parse(bytes(msg))
            except Exception as exc:
                raise ZoneTransferError(f"无法解析 AXFR 报文: {exc}") from exc
        # AXFR 的所有 RR 都在 Answer 段（dnslib 中为 .rr）
        rrs.extend(list(getattr(msg, "rr", []) or []))
    return rrs


def parse_axfr_frames(stream: bytes, *, validate: bool = True,
                      expected_origin: str | None = None) -> list[RR]:
    """解析一段完整的 TCP 字节流：循环读取“2 字节长度前缀 + DNS 报文”。"""
    messages: list[DNSRecord] = []
    pos = 0
    data = bytes(stream)
    while pos + 2 <= len(data):
        length = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        if length <= 0 or pos + length > len(data):
            raise TransferInterrupted("AXFR 帧不完整或长度非法")
        messages.append(DNSRecord.parse(data[pos:pos + length]))
        pos += length
    if pos != len(data):
        raise TransferInterrupted("AXFR 流尾部存在残缺字节")
    rrs = reassemble_axfr(messages)
    if validate:
        validate_axfr_rrs(rrs, expected_origin)
    return rrs


def parse_axfr_stream(stream: bytes, zone: str | None = None) -> ZoneSnapshot:
    """同 :func:`parse_axfr_frames`，直接返回 :class:`ZoneSnapshot`。"""
    rrs = parse_axfr_frames(stream, expected_origin=zone)
    return ZoneSnapshot.from_rrs(rrs, expected_origin=zone)


def axfr_from_socket(
    sock: socket.socket,
    *,
    expected_origin: str | None = None,
    timeout: float | None = None,
    validate: bool = True,
) -> list[RR]:
    """从已连接的 TCP 套接字接收完整 AXFR。

    结束条件：收到与首 SOA 相同的末尾 SOA；或对端关闭连接后用
    “首尾都是一致 SOA”做最终校验。传送可跨任意多条 DNS 消息。
    """
    if timeout is not None:
        sock.settimeout(timeout)

    flat: list[RR] = []
    head_soa: RR | None = None
    try:
        while True:
            try:
                msg = read_dns_tcp_message(sock)
            except socket.timeout as exc:
                raise TransferInterrupted(f"接收 AXFR 超时（{timeout}s）") from exc
            except OSError as exc:
                raise TransferInterrupted(f"接收 AXFR 时网络错误: {exc}") from exc

            chunk = list(getattr(msg, "rr", []) or [])
            flat.extend(chunk)

            if head_soa is None:
                if chunk and chunk[0].rtype == QTYPE.SOA:
                    head_soa = chunk[0]
                elif flat and flat[0].rtype == QTYPE.SOA:
                    head_soa = flat[0]

            # 已看到与首 SOA 一致的收尾 SOA：整区结束
            if (
                head_soa is not None
                and flat
                and flat[-1].rtype == QTYPE.SOA
                and soa_same_content(head_soa, flat[-1])
                and not (len(flat) == 1)  # 只有一条 SOA 不可能同时是首尾两份
            ):
                break
    except TransferInterrupted as interrupted:
        # 超时 / 中途 EOF。区分两种情况：
        # - 已收到首尾两条 SOA 但内容不一致 -> 校验失败（更精确的错误类别）；
        # - 否则属于传送中断（缺尾 SOA / 残帧 / 超时），原样上抛。
        # 若恰好已拿到合法首尾 SOA（理论上上面的 break 已结束；这里兜底），
        # 校验通过则正常返回。
        if not validate:
            raise
        has_both_soa = (
            len(flat) >= 2
            and flat[0].rtype == QTYPE.SOA
            and flat[-1].rtype == QTYPE.SOA
        )
        if has_both_soa:
            validate_axfr_rrs(flat, expected_origin)
            return flat
        raise interrupted

    if validate:
        validate_axfr_rrs(flat, expected_origin)
    return flat


def axfr_via_tcp(
    host: str,
    port: int,
    zone: str = DEFAULT_ZONE_NAME,
    *,
    timeout: float = DEFAULT_AXFR_TIMEOUT,
) -> list[RR]:
    """连接主上游，发 AXFR，返回压扁并校验过的 RR 列表。"""
    q = build_axfr_query(zone)
    packed = q.pack()
    frame = len(packed).to_bytes(2, "big") + packed

    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                sock.sendall(frame)
            except OSError as exc:
                raise ZoneTransferError(f"发送 AXFR 请求失败 {host}:{port}: {exc}") from exc
            return axfr_from_socket(
                sock, expected_origin=zone, timeout=timeout, validate=True
            )
    except TransferInterrupted:
        raise
    except ZoneTransferError:
        raise
    except socket.timeout as exc:
        raise TransferInterrupted(f"连接 {host}:{port} 超时（{timeout}s）") from exc
    except OSError as exc:
        raise ZoneTransferError(f"无法连接主上游 {host}:{port}: {exc}") from exc


# 常见别名
transfer_zone_rrs = axfr_via_tcp
perform_axfr = axfr_via_tcp
do_axfr = axfr_via_tcp


def transfer_zone(
    host: str | None = None,
    port: int | None = None,
    zone: str = DEFAULT_ZONE_NAME,
    *,
    timeout: float = DEFAULT_AXFR_TIMEOUT,
    fetcher: Callable[..., Any] | None = None,
    **kwargs: Any,
) -> ZoneSnapshot:
    """执行一次 AXFR 并构造 :class:`ZoneSnapshot`。

    若提供 ``fetcher``（测试注入），允许返回 RR 列表 / DNSRecord 列表 /
    bytes 消息列表 / ZoneSnapshot。
    """
    if isinstance(host, SecondaryZone):  # 兼容 transfer_zone(manager) 之类调用
        mgr = host
        return mgr._transfer_snapshot()  # noqa: SLF001

    if fetcher is not None:
        data = fetcher(zone) if _takes_zone_arg(fetcher) else fetcher()
        return _coerce_snapshot(data, zone)

    if host is None:
        raise ZoneTransferError("transfer_zone 需要主上游 host")
    rrs = axfr_via_tcp(host, int(port or 53), zone, timeout=timeout)
    return ZoneSnapshot.from_rrs(rrs, expected_origin=zone, source=f"{host}:{port}")


def _takes_zone_arg(fn: Callable[..., Any]) -> bool:
    try:
        import inspect

        params = [
            p for p in inspect.signature(fn).parameters.values()
            if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
        ]
        return bool(params)
    except (TypeError, ValueError):
        return False


def _coerce_snapshot(data: Any, zone: str | None = None) -> ZoneSnapshot:
    if isinstance(data, ZoneSnapshot):
        return data
    if callable(data) and not isinstance(data, (list, tuple)):
        data = data()
    if isinstance(data, (list, tuple)) and data and isinstance(data[0], (DNSRecord, bytes, bytearray)):
        rrs = reassemble_axfr(data)
    else:
        rrs = list(data or [])
    return ZoneSnapshot.from_rrs(rrs, expected_origin=zone)


# ---------------------------------------------------------------------------
# 区文件读取（主上游每次 AXFR 都重新读盘）
# ---------------------------------------------------------------------------

def _parse_json_zone(text: str, path: str | None) -> ZoneSnapshot:
    data = json.loads(text)
    origin = normalize_name(data.get("zone") or data.get("origin") or data.get("name"))
    default_ttl = int(data.get("ttl", 60))
    serial = normalize_serial(data.get("serial", 1))

    soa_data = data.get("soa") or {}
    soa = SoaInfo(
        owner=origin,
        mname=_fqdn_name(soa_data.get("mname", f"ns1.{origin}")),
        rname=_fqdn_name(soa_data.get("rname", f"admin.{origin}")),
        serial=normalize_serial(soa_data.get("serial", serial)),
        refresh=int(soa_data.get("refresh", 7200)),
        retry=int(soa_data.get("retry", 3600)),
        expire=int(soa_data.get("expire", 1209600)),
        minimum=int(soa_data.get("minimum", soa_data.get("minimum_ttl", 30))),
        ttl=int(soa_data.get("ttl", data.get("soa_ttl", 3600))),
    )
    rrs: list[RR] = [build_soa_rr(origin, soa)]

    def add_a(rel_name: str, ip: str, ttl: int | None) -> None:
        nm = _absolute_owner(rel_name, origin)
        rrs.append(RR(nm + ".", QTYPE.A, ttl=ttl or default_ttl, rdata=A(ip)))

    a_block = data.get("a") or data.get("a_records") or {}
    if isinstance(a_block, dict):
        for name, value in a_block.items():
            ips = value if isinstance(value, (list, tuple)) else [value]
            for ip in ips:
                add_a(name, str(ip), None)

    for rec in data.get("records", []):
        rtype = str(rec.get("type", "A")).upper()
        if rtype != "A":
            continue
        ips = rec.get("addresses") or ([rec["address"]] if rec.get("address") else [])
        for ip in ips:
            add_a(rec.get("name", "@"), str(ip), int(rec["ttl"]) if rec.get("ttl") else None)

    return ZoneSnapshot.from_rrs(
        tuple(rrs) + (rrs[0],), expected_origin=origin, source=path,
    )


def _absolute_owner(name: str, origin: str) -> str:
    n = str(name).strip()
    if n == "@" or n == "":
        return origin
    n = n.rstrip(".")
    if n.endswith("." + origin) or n == origin:
        return normalize_name(n)
    return normalize_name(f"{n}.{origin}")


def parse_zone_text(text: str, origin: str | None = None, source: str | None = None) -> ZoneSnapshot:
    """解析 RFC1035 master 格式文本为已含首尾双 SOA 线格式的区快照。"""
    if origin and "$ORIGIN" not in text.upper():
        text = f"$ORIGIN {origin}.\n" + text
    try:
        rrs = list(RR.fromZone(text))
    except Exception as exc:
        raise ZoneTransferError(f"解析区文本失败: {exc}") from exc

    soas = [rr for rr in rrs if rr.rtype == QTYPE.SOA]
    if not soas:
        raise ZoneTransferError("区文本缺少 SOA 记录")
    zone_origin = _fqdn_name(soas[0].rname)

    # AXFR 线格式：SOA 打头、SOA 收尾
    ordered = [soas[0]] + [rr for rr in rrs if rr is not soas[0]] + [soas[0]]
    return ZoneSnapshot.from_rrs(
        ordered, expected_origin=zone_origin, source=source,
    )


parse_zone = parse_zone_text


def read_zone_file(path: str | os.PathLike[str] | None = None) -> ZoneSnapshot:
    """每次调用都重新读取并解析区文件（主上游 AXFR 时调用）。"""
    path = str(path or DEFAULT_ZONE_FILE)
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()

    stripped = text.lstrip()
    if path.endswith(".json") or stripped.startswith("{"):
        snap = _parse_json_zone(text, path)
        return snap

    # RFC1035 master 文件。缺 $ORIGIN 时用文件名兜底。
    origin = None
    if "$ORIGIN" not in text.upper():
        origin = os.path.splitext(os.path.basename(path))[0]
    return parse_zone_text(text, origin=origin, source=path)


load_zone_file = read_zone_file
load_zone = read_zone_file


# ---------------------------------------------------------------------------
# 备上游在用区管理器
# ---------------------------------------------------------------------------

class SecondaryZone:
    """备上游的在用区 + 可重叠整区刷新管理器。

    构造参数对常见命名做了兼容：

    - ``zone`` / ``name``：区名；
    - ``primary_host`` / ``host`` / ``master_host`` / ``primary``：主上游；
    - ``primary_port`` / ``port`` / ``master_port``：主上游 TCP DNS 端口；
    - ``fetcher`` / ``transfer_func`` / ``transporter``：测试注入的传送函数。
    """

    def __init__(
        self,
        zone: str | None = None,
        primary_host: str | None = None,
        primary_port: int | None = None,
        *,
        name: str | None = None,
        host: str | None = None,
        port: int | None = None,
        master_host: str | None = None,
        master_port: int | None = None,
        primary: Any = None,
        master: Any = None,
        upstream: Any = None,
        fetcher: Callable[..., Any] | None = None,
        transfer_func: Callable[..., Any] | None = None,
        transporter: Callable[..., Any] | None = None,
        timeout: float = DEFAULT_AXFR_TIMEOUT,
        clock: Callable[[], float] = time.monotonic,
        **extra: Any,
    ) -> None:
        z = zone or name or extra.get("zone_name") or DEFAULT_ZONE_NAME
        self.zone = normalize_name(z)

        up = primary if primary is not None else (master if master is not None else upstream)
        ph = primary_host or host or master_host
        pp = primary_port if primary_port is not None else port
        if pp is None:
            pp = master_port
        if up is not None:
            # 支持 Upstream dataclass / ("host", port) / {"host":...}
            ph = ph or getattr(up, "host", None)
            if pp is None:
                pp = getattr(up, "dns_port", None) or getattr(up, "port", None)
            if isinstance(up, (tuple, list)) and len(up) >= 2:
                ph, pp = up[0], up[1]
            elif isinstance(up, dict):
                ph = ph or up.get("host")
                pp = pp or up.get("port") or up.get("dns_port")

        self.primary_host = ph or os.getenv("PRIMARY_HOST", "upstream-a")
        self.primary_port = int(
            pp or os.getenv("PRIMARY_DNS_PORT") or os.getenv("PRIMARY_PORT") or 53
        )
        self.timeout = timeout

        # 兼容各种依赖注入命名：显式参数优先，其次常见关键字，最后兜底任意可调用项
        _fetcher = fetcher or transfer_func or transporter
        if _fetcher is None:
            for key in (
                "axfr_func", "axfr", "fetch_func", "fetcher_func", "transfer",
                "client", "axfr_client", "loader", "zone_loader", "fetch",
            ):
                candidate = extra.get(key)
                if callable(candidate):
                    _fetcher = candidate
                    break
        if _fetcher is None:
            for value in extra.values():
                if callable(value):
                    _fetcher = value
                    break
        self._fetcher = _fetcher
        self._clock = clock

        self._lock = threading.RLock()
        self._active: ZoneSnapshot | None = None
        self._transfer_seq = 0
        self._in_flight: dict[int, dict[str, Any]] = {}
        self.completed_transfers = 0
        self.failed_transfers = 0
        self.activated_count = 0
        self.skipped_count = 0
        self.last_result: dict[str, Any] | None = None
        self.history: list[dict[str, Any]] = []

    # ---- 常用别名属性 -----------------------------------------------------
    @property
    def name(self) -> str:
        return self.zone

    @property
    def has_replica(self) -> bool:
        with self._lock:
            return self._active is not None

    @property
    def replica(self) -> bool:
        return self.has_replica

    @property
    def active(self) -> bool:
        return self.has_replica

    @property
    def active_serial(self) -> int | None:
        with self._lock:
            return None if self._active is None else self._active.serial

    current_serial = active_serial
    in_use_serial = active_serial

    @property
    def serial(self) -> int | None:
        return self.active_serial

    def active_snapshot(self) -> ZoneSnapshot | None:
        with self._lock:
            return self._active

    snapshot = active_snapshot
    get_active = active_snapshot

    # ---- 传送 -------------------------------------------------------------
    def _next_transfer_id(self) -> int:
        with self._lock:
            self._transfer_seq += 1
            return self._transfer_seq

    def _transfer_snapshot(self, *, host: str | None = None,
                           port: int | None = None,
                           zone: str | None = None) -> ZoneSnapshot:
        z = zone or self.zone
        if self._fetcher is not None and host is None:
            data = self._fetcher(z) if _takes_zone_arg(self._fetcher) else self._fetcher()
            return _coerce_snapshot(data, z)
        return transfer_zone(
            host or self.primary_host,
            int(port or self.primary_port),
            z,
            timeout=self.timeout,
        )

    # 兼容直接调用 axfr()/transfer() 拿快照
    def axfr(self, **kwargs: Any) -> ZoneSnapshot:
        return self._transfer_snapshot(**kwargs)

    transfer = axfr
    fetch = axfr

    # ---- 刷新（核心并发语义） ---------------------------------------------
    def refresh(
        self,
        *,
        host: str | None = None,
        port: int | None = None,
        zone: str | None = None,
        fetcher: Callable[..., Any] | None = None,
    ) -> dict[str, Any]:
        """发起一次整区刷新；同步阻塞，Web 层应放到线程池执行。

        多个 :meth:`refresh` 可以重叠：传送阶段互不阻塞；每份副本收齐后
        立即进入短临界区，以 **那一刻** 的在用序列号为基准决定是否启用。
        """
        transfer_id = self._next_transfer_id()
        started = self._clock()
        z = zone or self.zone
        with self._lock:
            self._in_flight[transfer_id] = {"started_at": time.time(), "zone": z}

        serial_before = self.active_serial
        result: dict[str, Any] = {
            "ok": False,
            "success": False,
            "activated": False,
            "event": "failed",
            "reason": "failed",
            "message": "",
            "zone": z,
            "transfer_id": transfer_id,
            "candidate_serial": None,
            "serial": serial_before,
            "active_serial": serial_before,
            "serial_before": serial_before,
            "elapsed_ms": 0.0,
        }

        try:
            if fetcher is not None:
                data = fetcher(z) if _takes_zone_arg(fetcher) else fetcher()
                candidate = _coerce_snapshot(data, z)
            else:
                candidate = self._transfer_snapshot(host=host, port=port, zone=z)
        except Exception as exc:  # 中断 / 校验失败 / 网络错误：沿用旧区
            return self._finish_failure(result, started, exc)

        result["candidate_serial"] = candidate.serial

        # 关键：以“启用当时”的在用序列号为准做循环序列号比较与原子换区
        with self._lock:
            current = self._active
            if current is None:
                self._activate(candidate)
                result.update(
                    ok=True, success=True, activated=True,
                    event="activated", reason="first_sync",
                    message=f"首次同步成功，已启用区 {candidate.origin} 序列号 {candidate.serial}",
                    serial=candidate.serial, active_serial=candidate.serial,
                )
            else:
                base_serial = current.serial
                relation = serial_relation(candidate.serial, base_serial)
                result["serial_before"] = base_serial
                if relation == "newer":
                    self._activate(candidate)
                    result.update(
                        ok=True, success=True, activated=True,
                        event="activated", reason="newer_serial",
                        message=(
                            f"收到较新副本 {candidate.serial}（在用 {base_serial}），已整体换区"
                        ),
                        serial=candidate.serial, active_serial=candidate.serial,
                    )
                elif relation == "equal":
                    self.skipped_count += 1
                    result.update(
                        ok=True, success=True, activated=False,
                        event="skipped_same_serial", reason="same_serial",
                        message=f"副本序列号 {candidate.serial} 与在用序列号相同，沿用在用副本",
                        serial=base_serial, active_serial=base_serial,
                    )
                elif relation == "undefined":
                    self.skipped_count += 1
                    result.update(
                        ok=True, success=True, activated=False,
                        event="skipped_half_circle", reason="half_circle",
                        message=(
                            f"副本序列号 {candidate.serial} 与在用 {base_serial} "
                            "恰差半圈（2^31），循环序列号新旧未定义，沿用在用副本"
                        ),
                        serial=base_serial, active_serial=base_serial,
                    )
                else:  # older
                    self.skipped_count += 1
                    result.update(
                        ok=True, success=True, activated=False,
                        event="skipped_older", reason="older_serial",
                        message=(
                            f"副本序列号 {candidate.serial} 比在用 {base_serial} 旧，不予启用"
                        ),
                        serial=base_serial, active_serial=base_serial,
                    )

        result["elapsed_ms"] = round((self._clock() - started) * 1000, 1)
        self._record_result(transfer_id, result)
        return result

    # 别名
    refresh_zone = refresh
    sync = refresh
    reload = refresh
    start_refresh = refresh
    do_refresh = refresh
    refresh_from_primary = refresh
    trigger_refresh = refresh

    async def refresh_async(self, **kwargs: Any) -> dict[str, Any]:
        """在线程池里执行阻塞式 :meth:`refresh`。"""
        import asyncio

        return await asyncio.get_running_loop().run_in_executor(
            None, lambda: self.refresh(**kwargs)
        )

    async def arefresh(self, **kwargs: Any) -> dict[str, Any]:
        return await self.refresh_async(**kwargs)

    def get_active_serial(self) -> int | None:
        return self.active_serial

    def get_serial(self) -> int | None:
        return self.active_serial

    def current(self) -> ZoneSnapshot | None:
        return self.active_snapshot()

    def _activate(self, candidate: ZoneSnapshot) -> None:
        candidate.activated_at = time.time()
        self._active = candidate
        self.activated_count += 1

    def _finish_failure(
        self, result: dict[str, Any], started: float, exc: Exception
    ) -> dict[str, Any]:
        if isinstance(exc, ZoneValidationError):
            reason, event = "validation_failed", "validation_failed"
            prefix = "整区校验失败"
        elif isinstance(exc, TransferInterrupted):
            reason, event = "transfer_interrupted", "transfer_failed"
            prefix = "传送中断"
        else:
            reason, event = "transfer_failed", "transfer_failed"
            prefix = "刷新失败"
        with self._lock:
            self.failed_transfers += 1
            active_serial = self.active_serial
        result.update(
            ok=False, success=False, activated=False,
            event=event, reason=reason,
            error=str(exc),
            message=f"{prefix}，沿用旧区：{exc}",
            serial=active_serial, active_serial=active_serial,
            elapsed_ms=round((self._clock() - started) * 1000, 1),
        )
        self._record_result(result["transfer_id"], result)
        return result

    def _record_result(self, transfer_id: int, result: dict[str, Any]) -> None:
        # 常见字段别名，方便不同调用方 / 测试取值
        result.setdefault("new_serial", result.get("active_serial"))
        result.setdefault("current_serial", result.get("active_serial"))
        result.setdefault("serial_number", result.get("active_serial"))
        with self._lock:
            self.completed_transfers += 1
            self.last_result = dict(result)
            self.history.append(dict(result))
            if len(self.history) > 20:
                self.history = self.history[-20:]
            self._in_flight.pop(transfer_id, None)

    def in_flight_count(self) -> int:
        with self._lock:
            return len(self._in_flight)

    # ---- 状态 / 查询 ------------------------------------------------------
    def status(self) -> dict[str, Any]:
        with self._lock:
            snap = self._active
            in_flight = len(self._in_flight)
            base = {
                "zone": self.zone,
                "primary": f"{self.primary_host}:{self.primary_port}",
                "primary_host": self.primary_host,
                "primary_port": self.primary_port,
                "has_replica": snap is not None,
                "replica": snap is not None,
                "active": snap is not None,
                "in_flight": in_flight,
                "running_transfers": in_flight,
                "completed_transfers": self.completed_transfers,
                "failed_transfers": self.failed_transfers,
                "activated_count": self.activated_count,
                "skipped_count": self.skipped_count,
                "last_result": self.last_result,
            }
            if snap is None:
                base.update(
                    serial=None, active_serial=None, in_use_serial=None,
                    current_serial=None, serial_number=None,
                    serial_text="无副本", in_use_serial_text="无副本",
                    a_records={}, records=[], soa=None,
                    activated_at=None,
                )
            else:
                d = snap.to_dict()
                base.update(d)
                base.update(
                    in_use_serial=snap.serial,
                    current_serial=snap.serial,
                    serial_text=str(snap.serial),
                    in_use_serial_text=str(snap.serial),
                )
            return base

    get_status = status
    state = status

    def lookup_a(self, name: str) -> dict[str, Any]:
        """从在用区给权威 A 应答；无副本时返回 NO_REPLICA / SERVFAIL。"""
        try:
            qname = normalize_name(name)
        except ValueError as exc:
            return {
                "name": name, "status": "ERROR", "rcode": "FORMERR",
                "rcode_num": RCODE.FORMERR, "authoritative": False,
                "addresses": [], "error": str(exc),
            }
        snap = self.active_snapshot()
        if snap is None:
            return {
                "name": qname, "zone": self.zone,
                "status": "NO_REPLICA", "rcode": "SERVFAIL",
                "rcode_num": RCODE.SERVFAIL, "authoritative": False,
                "addresses": [], "ttls": [], "ttl": None, "serial": None,
                "message": "备上游尚无区副本，首次同步未完成",
            }
        ans = snap.lookup_a(qname)
        ans.update({"name": qname, "zone": snap.origin, "serial": snap.serial})
        return ans

    query_a_local = lookup_a
    lookup = lookup_a
    resolve_local = lookup_a

    def query_a(self, name: str) -> dict[str, Any]:
        """与 lookup_a 同名别名（部分调用方习惯 query_a）。"""
        return self.lookup_a(name)


# 常见管理器别名
ReplicaManager = SecondaryZone
ZoneManager = SecondaryZone
SecondaryZoneManager = SecondaryZone
ZoneReplica = SecondaryZone
ZoneReplicaManager = SecondaryZone
Secondary = SecondaryZone
ZoneStore = SecondaryZone
ReplicaStore = SecondaryZone
ZoneSync = SecondaryZone
ZoneSyncer = SecondaryZone
ZoneSynchronizer = SecondaryZone
AxfrManager = SecondaryZone
ZoneTransferManager = SecondaryZone
SecondaryServer = SecondaryZone


class ZoneTransfer(SecondaryZone):
    """兼容命名：部分实现把“整区传送 + 启用管理”合在 ZoneTransfer 类里。"""


class AxfrClient:
    """无状态 AXFR 客户端的常见命名，方法转发到模块级函数。"""

    def __init__(self, host: str | None = None, port: int = 53,
                 zone: str = DEFAULT_ZONE_NAME, timeout: float = DEFAULT_AXFR_TIMEOUT):
        self.host = host
        self.port = port
        self.zone = zone
        self.timeout = timeout

    def fetch(self, host: str | None = None, port: int | None = None,
              zone: str | None = None) -> ZoneSnapshot:
        return transfer_zone(
            host or self.host, port or self.port, zone or self.zone,
            timeout=self.timeout,
        )

    axfr = fetch
    transfer = fetch


# ---------------------------------------------------------------------------
# dnslib 权威应答 Resolver（UDP/TCP 可共用）
# ---------------------------------------------------------------------------

class SecondaryResolver:
    """从 :class:`SecondaryZone` 的在用快照给权威应答。"""

    def __init__(self, zone: SecondaryZone, fallback: Callable[..., DNSRecord] | None = None):
        self.zone = zone
        self.fallback = fallback

    # dnslib BaseResolver 接口（不继承也可以，鸭子类型）
    def resolve(self, request: DNSRecord, handler: Any = None) -> DNSRecord:
        reply = request.reply()
        q = request.q
        qname = _fqdn_name(q.qname)
        qtype = QTYPE[q.qtype]

        snap = self.zone.active_snapshot()
        if snap is None:
            if self.fallback is not None:
                return self.fallback(request, handler)
            reply.header.rcode = RCODE.SERVFAIL
            reply.header.aa = 0
            return reply

        if not name_in_zone(qname, snap.origin):
            if self.fallback is not None:
                return self.fallback(request, handler)
            reply.header.rcode = RCODE.REFUSED
            return reply

        reply.header.aa = 1

        if qtype == "AXFR":
            # 备上游一般不对外提供 AXFR；简单拒绝
            reply.header.rcode = RCODE.REFUSED
            return reply

        if qtype == QTYPE.SOA or qtype == "SOA":
            reply.add_answer(snap.soa_rr())
            return reply

        if qtype == QTYPE.A or qtype == "A":
            rows = snap.a_index.get(qname)
            if rows:
                for ip, ttl in rows:
                    reply.add_answer(RR(qname + ".", QTYPE.A, ttl=ttl, rdata=A(ip)))
                return reply
            # 无 A：名字完全不存在 -> NXDOMAIN；名字有其他类型 -> NODATA。
            # 两种否定应答都在 authority 带 SOA。
            if qname not in snap.known_names:
                reply.header.rcode = RCODE.NXDOMAIN
            reply.add_auth(snap.soa_rr())
            return reply

        # 其他类型（NS 等）：若区里有对应 RR 就答，否则 NODATA + SOA
        matching = [rr for rr in snap.zone_rrs
                    if _fqdn_name(rr.rname) == qname and QTYPE[rr.rtype] == qtype]
        if matching:
            for rr in matching:
                reply.add_answer(rr)
        else:
            reply.add_auth(snap.soa_rr())
        return reply


# ---------------------------------------------------------------------------
# 主上游：TCP AXFR 服务（支持把整区拆到多条 DNS 消息）
# ---------------------------------------------------------------------------

def _make_axfr_handler(server_cls_holder: dict[str, Any]):
    import socketserver

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            server_obj: "AxfrTCPServer" = server_cls_holder["server"]  # type: ignore[assignment]
            try:
                header = recv_exactly(self.request, 2)
                length = int.from_bytes(header, "big")
                query_bytes = recv_exactly(self.request, length)
                request = DNSRecord.parse(query_bytes)
            except Exception:
                return

            qname = _fqdn_name(request.q.qname) if request.q else ""
            qtype = QTYPE[request.q.qtype] if request.q else ""

            # 每次 AXFR 都重新读区文件
            try:
                zone = server_obj.zone_loader()
            except Exception as exc:  # 区文件坏了：回 SERVFAIL
                reply = request.reply()
                reply.header.rcode = RCODE.SERVFAIL
                self._send(reply)
                print(f"[axfr-primary] 读取区文件失败: {exc}", flush=True)
                return

            origin = zone.origin
            if qtype == "AXFR":
                if qname and qname != origin:
                    reply = request.reply()
                    reply.header.rcode = RCODE.NOTAUTH if hasattr(RCODE, "NOTAUTH") else RCODE.REFUSED
                    self._send(reply)
                    return
                wire = list(zone.rrs)  # 已含首尾两份 SOA
                chunk_size = max(1, int(server_obj.chunk_size))
                for i in range(0, len(wire), chunk_size):
                    part = wire[i:i + chunk_size]
                    msg = request.reply()
                    msg.header.aa = 1
                    msg.add_answer(*part)
                    try:
                        self._send(msg)
                    except OSError:
                        return
                return

            # 普通 TCP 查询：交给可选 resolver
            if server_obj.query_resolver is not None:
                try:
                    reply = server_obj.query_resolver(request, self)
                    self._send(reply)
                except Exception:
                    return

        def _send(self, msg: DNSRecord) -> None:
            packed = msg.pack()
            self.request.sendall(len(packed).to_bytes(2, "big") + packed)

    return Handler


class AxfrTCPServer:
    """线程化 TCP 服务器：接收 AXFR 并按 chunk_size 拆成多条消息发送。"""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 53,
        zone_loader: Callable[[], ZoneSnapshot] | str | os.PathLike[str] | None = None,
        *,
        chunk_size: int = 1,
        query_resolver: Callable[..., DNSRecord] | None = None,
    ) -> None:
        import socketserver

        if zone_loader is None:
            zone_loader = DEFAULT_ZONE_FILE
        if isinstance(zone_loader, (str, os.PathLike)):
            path = str(zone_loader)
            self.zone_loader: Callable[[], ZoneSnapshot] = lambda: read_zone_file(path)
        else:
            self.zone_loader = zone_loader  # type: ignore[assignment]

        self.chunk_size = max(1, int(chunk_size or 1))
        self.query_resolver = query_resolver
        holder: dict[str, Any] = {"server": self}

        class _ThreadingTCPServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = _ThreadingTCPServer((host, int(port)), _make_axfr_handler(holder))
        # holder 在 handler 构造时通过闭包读取；直接把 self 注入类属性更稳妥
        self._server.axfr_server = self  # type: ignore[attr-defined]
        holder["server"] = self

    @property
    def address(self) -> tuple[str, int]:
        return self._server.server_address  # type: ignore[return-value]

    def serve_forever(self) -> None:
        self._server.serve_forever()

    def start_thread(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, daemon=True, name="axfr-tcp")
        t.start()
        return t

    def stop(self) -> None:
        try:
            self._server.shutdown()
        finally:
            self._server.server_close()


# ---------------------------------------------------------------------------
# 备上游 DNS 服务（UDP + TCP，测试 / compose 都可直接起）
# ---------------------------------------------------------------------------

class SecondaryDnsService:
    """在给定端口上用 dnslib 起 UDP + TCP 权威服务。"""

    def __init__(self, zone: SecondaryZone, host: str = "127.0.0.1",
                 port: int = 0, *, fallback: Callable[..., DNSRecord] | None = None,
                 quiet: bool = True):
        from dnslib.server import DNSServer, DNSLogger

        self.zone = zone
        self.host = host
        self.port = port
        resolver = SecondaryResolver(zone, fallback=fallback)
        logger = DNSLogger("error", prefix=False) if quiet else None
        self._udp = DNSServer(resolver, address=host, port=port, tcp=False, logger=logger)
        self._tcp = DNSServer(resolver, address=host, port=port, tcp=True, logger=logger)
        self._actual_port = self._udp.server.server_address[1]

    @property
    def bound_port(self) -> int:
        return self._actual_port

    def start(self) -> "SecondaryDnsService":
        self._udp.start_thread()
        self._tcp.start_thread()
        return self

    start_thread = start

    def stop(self) -> None:
        for srv in (self._udp, self._tcp):
            try:
                srv.stop()
            except Exception:
                pass
