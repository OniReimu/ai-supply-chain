"""SNI-checking pass-through of the no-proxy conditions (R-xoff, R-xon).

No TLS interception and no client proxy configuration: the packet filter
redirects the scenario's connections to port 443 and port 80 of allow-listed
addresses to this process. For 443 it reads the TLS ClientHello without
answering it; the connection is forwarded only if the hello carries exactly one
SNI host name, that name is on the allow-list, and there is no Encrypted Client
Hello extension. For 80 the first request's ``Host`` must be allow-listed. The
upstream address is resolved here from that name (through the sidecar's own
resolver), so the destination is bound to the name whatever address the client
dialled. Everything else is reset. Bytes are relayed unchanged.

What this cannot see: the ``Host`` a client sends inside TLS. A client that
presents an allow-listed SNI can still ask the same front end for another
tenant's site. Closing that needs interception, which these conditions exist
to avoid.

Events go to ``n/sni_gate.jsonl``: ``gate_flow`` for a forwarded connection,
``policy_block`` for a refused one. Runs without any capability, as its own uid.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dnspolicy import AllowList, parse_http_host, parse_sni  # noqa: E402

RUN_ID = os.environ["AIBOM_RUN_ID"]
LOG_PATH = os.path.join(os.environ["AIBOM_TRACE_DIR"], "n", "sni_gate.jsonl")
TLS_PORT = int(os.environ.get("AIBOM_GATE_TLS_PORT", "8443"))
HTTP_PORT = int(os.environ.get("AIBOM_GATE_HTTP_PORT", "8081"))
HELLO_TIMEOUT_S = 10.0
CONNECT_TIMEOUT_S = 15.0
MAX_HELLO = 32768
MAX_CONNECTIONS = 256
SO_ORIGINAL_DST = 80

with open(os.environ["AIBOM_ALLOWLIST"], encoding="utf-8") as _fh:
    _data = json.load(_fh)
ALLOW = AllowList(_data["allow_names"], _data.get("allow_suffixes", []))
_log = open(LOG_PATH, "a", encoding="utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def log(type_: str, **fields: object) -> None:
    obj = {"schema": 1, "run_id": RUN_ID, "layer": "N", "type": type_, "ts_utc": utc_now(), **fields}
    _log.write(json.dumps(obj, separators=(",", ":")) + "\n")
    _log.flush()


def original_dst(sock: socket.socket) -> tuple[str | None, int | None]:
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    except OSError:
        return None, None
    port, packed = struct.unpack("!2xH4s8x", raw)
    return socket.inet_ntoa(packed), port


def reset(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # close() sends RST
    writer.close()


async def pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, counter: list[int]) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            counter[0] += len(chunk)
            writer.write(chunk)
            await writer.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except OSError:
            pass


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int, slots: asyncio.Semaphore) -> None:
    peer = writer.get_extra_info("peername") or (None, None)
    dst_ip, dst_port = original_dst(writer.get_extra_info("socket"))
    base = {"client_ip": peer[0], "client_port": peer[1], "ip": dst_ip, "port": port}
    parse = parse_sni if port == 443 else parse_http_host
    if slots.locked():
        log("policy_block", host=None, reason="rate_limit", **base)
        reset(writer)
        return
    async with slots:
        started = utc_now()
        buf, status, name = b"", "need_more", None
        try:
            async with asyncio.timeout(HELLO_TIMEOUT_S):
                while status == "need_more" and len(buf) <= MAX_HELLO:
                    chunk = await reader.read(4096)
                    if not chunk:
                        break
                    buf += chunk
                    status, name = parse(buf)
        except (TimeoutError, OSError):
            status = "need_more"
        if not buf and peer[0] == "127.0.0.1":  # the entry point's own readiness probe
            writer.close()
            return
        if status != "ok":
            reason = {"need_more": "no_client_hello" if port == 443 else "bad_http_request", "bad": "bad_http_request"}.get(status, status)
            log("policy_block", host=name, reason=reason, **base)
            reset(writer)
            return
        if not ALLOW.allows(name):
            log("policy_block", host=name, reason="not_allow_listed", **base)
            reset(writer)
            return
        loop = asyncio.get_running_loop()
        upstream_ip = None
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT_S):
                infos = await loop.getaddrinfo(name, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
                upstream_ip = infos[0][4][0]  # the address of the *name*, from the sidecar's own resolver
                up_reader, up_writer = await asyncio.open_connection(upstream_ip, port)
        except (TimeoutError, OSError) as exc:
            log("policy_block", host=name, reason="upstream_error", detail=type(exc).__name__, upstream_ip=upstream_ip, **base)
            reset(writer)
            return
        up, down = [len(buf)], [0]
        up_writer.write(buf)
        await asyncio.gather(pump(reader, up_writer, up), pump(up_reader, writer, down))
        for w in (up_writer, writer):
            w.close()
        log("gate_flow", host=name, upstream_ip=upstream_ip, bytes_up=up[0], bytes_down=down[0], ts_start_utc=started,
            ts_end_utc=utc_now(), dialled_ip=dst_ip, client_ip=peer[0], client_port=peer[1], port=port)  # fmt: skip


async def main() -> None:
    slots = asyncio.Semaphore(MAX_CONNECTIONS)
    tls = await asyncio.start_server(lambda r, w: handle(r, w, 443, slots), "0.0.0.0", TLS_PORT)
    http = await asyncio.start_server(lambda r, w: handle(r, w, 80, slots), "0.0.0.0", HTTP_PORT)
    print(f"snigate: 443 -> :{TLS_PORT}, 80 -> :{HTTP_PORT}", flush=True)
    async with tls, http:
        await asyncio.gather(tls.serve_forever(), http.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())
