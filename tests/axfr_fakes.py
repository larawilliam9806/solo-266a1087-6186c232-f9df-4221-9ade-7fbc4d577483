"""测试用脚本化 TCP AXFR 主上游：可分块、中途断开、发坏首尾 SOA。"""
from __future__ import annotations

import socket
import threading
from typing import Callable

from dnslib import DNSRecord


def free_tcp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def frame_message(msg: DNSRecord) -> bytes:
    packed = msg.pack()
    return len(packed).to_bytes(2, "big") + packed


def send_rrs_chunked(
    conn: socket.socket, req: DNSRecord, rrs, *, rr_per_message: int = 1
) -> int:
    """把 rrs 按每 rr_per_message 条装进独立 DNS 消息发送，返回消息数。"""
    count = 0
    step = max(1, rr_per_message)
    for i in range(0, len(rrs), step):
        reply = req.reply()
        reply.header.aa = 1
        reply.add_answer(*rrs[i:i + step])
        conn.sendall(frame_message(reply))
        count += 1
    return count


class ScriptedAxfrPrimary:
    """在随机端口起 TCP 服务，每个连接先读请求帧，再调用 script(conn, req)。"""

    def __init__(self, script: Callable[[socket.socket, DNSRecord], None]):
        self.script = script
        self.port = free_tcp_port()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", self.port))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.connections = 0
        self._conn_lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self._conn_lock:
                self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _read_request(self, conn: socket.socket) -> DNSRecord | None:
        conn.settimeout(2)
        try:
            header = self._recv_exact(conn, 2)
            length = int.from_bytes(header, "big")
            body = self._recv_exact(conn, length)
            return DNSRecord.parse(body)
        except Exception:
            return None

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise OSError("closed")
            data += chunk
        return data

    def _handle(self, conn: socket.socket) -> None:
        try:
            req = self._read_request(conn)
            if req is None:
                return
            self.script(conn, req)
        except Exception:
            # 脚本也可能主动制造断连，异常无需上抛
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
