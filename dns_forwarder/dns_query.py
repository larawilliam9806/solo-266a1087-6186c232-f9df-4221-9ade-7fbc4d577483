"""dnslib 底层查询与 TTL 解析。"""
from __future__ import annotations

import socket
from dataclasses import dataclass

from dnslib import QTYPE, RCODE, RR, DNSQuestion, DNSRecord

from .cache import DEFAULT_NEGATIVE_TTL
from .models import normalize_name

# 单次 UDP 查询超时（秒）。上游的"答复延迟"是 sleep 之后才回包，
# 所以这里要大于演示允许设置的最大延迟。
DEFAULT_QUERY_TIMEOUT = 10.0


class DnsQueryError(Exception):
    """网络层 / 解析层错误（超时、拒连、坏包等）。"""


@dataclass
class DnsReply:
    rcode: str                       # "NOERROR" / "NXDOMAIN" / ...
    addresses: tuple[str, ...]
    ttl: int                         # 按 DNS 规则计算出的可缓存 TTL
    raw_ttls: tuple[int, ...]        # 报文里实际带的 TTL，便于页面展示
    authoritative: bool = False      # AA 标志（备上游应用区给权威应答）
    truncated: bool = False
    serial: int | None = None        # 若应答带 SOA，尝试提取其序列号


def build_query(name: str) -> DNSRecord:
    qname = normalize_name(name)
    q = DNSRecord()
    q.add_question(DNSQuestion(qname, QTYPE.A))
    q.header.rd = 1
    return q


def _send_udp(q: DNSRecord, host: str, port: int, timeout: float) -> DNSRecord:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(q.pack(), (host, port))
            data, _ = sock.recvfrom(65535)
        finally:
            sock.close()
    except socket.timeout as exc:
        raise DnsQueryError(f"查询 {host}:{port} 超时（{timeout}s）") from exc
    except OSError as exc:
        raise DnsQueryError(f"查询 {host}:{port} 失败: {exc}") from exc

    try:
        reply = DNSRecord.parse(data)
    except Exception as exc:  # dnslib 抛的异常类型比较杂
        raise DnsQueryError(f"无法解析上游回包: {exc}") from exc

    # TC=1：按 RFC 1035 用 TCP 重查，拿完整记录
    if getattr(reply.header, "tc", 0):
        return _send_tcp(q, host, port, timeout)
    return reply


def _send_tcp(q: DNSRecord, host: str, port: int, timeout: float) -> DNSRecord:
    packed = q.pack()
    frame = len(packed).to_bytes(2, "big") + packed
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(frame)
            header = _recv_exact(sock, 2)
            length = int.from_bytes(header, "big")
            data = _recv_exact(sock, length)
    except socket.timeout as exc:
        raise DnsQueryError(f"TCP 查询 {host}:{port} 超时（{timeout}s）") from exc
    except OSError as exc:
        raise DnsQueryError(f"TCP 查询 {host}:{port} 失败: {exc}") from exc
    try:
        return DNSRecord.parse(data)
    except Exception as exc:
        raise DnsQueryError(f"无法解析上游 TCP 回包: {exc}") from exc


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise OSError("TCP 连接被对端提前关闭")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _positive_ttl(records: list[RR]) -> int:
    # RFC 2181：多条 RR 时取最小 TTL
    return min(int(rr.ttl) for rr in records) if records else DEFAULT_NEGATIVE_TTL


def _negative_ttl(reply: DNSRecord) -> int:
    # RFC 2308：NXDOMAIN/NODATA 的 TTL 取权威区 SOA 的 MINIMUM 字段，
    # 且不得超过 SOA 记录自身的 TTL
    soas = [rr for rr in reply.auth if rr.rtype == QTYPE.SOA]
    if soas:
        soa = soas[0]
        minimum = int(soa.rdata.times[4])
        return max(0, min(int(soa.ttl), minimum))
    return DEFAULT_NEGATIVE_TTL


def _soa_serial(reply: DNSRecord) -> int | None:
    soas = [rr for rr in reply.auth if rr.rtype == QTYPE.SOA] or [
        rr for rr in reply.rr if rr.rtype == QTYPE.SOA
    ]
    if not soas:
        return None
    try:
        return int(soas[0].rdata.times[0]) & 0xFFFFFFFF
    except Exception:
        return None


def query_a_full(
    name: str, host: str, port: int, timeout: float = DEFAULT_QUERY_TIMEOUT
) -> DnsReply:
    """同 :func:`query_a`，但额外保留 AA / TC / SOA 序列号等标志。"""
    q = build_query(name)
    reply = _send_udp(q, host, port, timeout)

    rcode = RCODE.get(reply.header.rcode)
    answers = [rr for rr in reply.rr if rr.rtype == QTYPE.A]
    raw_ttls = tuple(int(rr.ttl) for rr in answers)
    aa = bool(getattr(reply.header, "aa", 0))
    tc = bool(getattr(reply.header, "tc", 0))
    serial = _soa_serial(reply)

    if rcode == "NXDOMAIN":
        return DnsReply("NXDOMAIN", (), _negative_ttl(reply), raw_ttls, aa, tc, serial)

    if rcode != "NOERROR":
        raise DnsQueryError(f"上游返回错误码 {rcode}")

    if not answers:
        # NOERROR 但没有 A 记录 = NODATA，同样按 RFC 2308 做否定缓存
        return DnsReply("NODATA", (), _negative_ttl(reply), raw_ttls, aa, tc, serial)

    addresses = tuple(str(rr.rdata) for rr in answers)
    return DnsReply(
        "OK", addresses, _positive_ttl(answers), raw_ttls, aa, tc, serial
    )


def query_a(
    name: str, host: str, port: int, timeout: float = DEFAULT_QUERY_TIMEOUT
) -> DnsReply:
    """向单个上游发一次 A 查询并解析结果。"""
    return query_a_full(name, host, port, timeout)
