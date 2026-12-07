"""Allow-list DNS resolver of the aibom sidecar (Layer N, ``n/dns.jsonl``).

* Only type A queries for a name on the allow-list are resolved, through the
  upstream resolver. Other query types for such a name get an empty answer;
  every other name gets NXDOMAIN and nothing about it is forwarded.
* The answer to the client contains only A records owned by the queried name.
  CNAME chains are followed here and never passed through; an upstream answer
  with a record that is not on the chain, or with a non-global address, is
  refused (``dnspolicy.addresses_for``).
* Addresses go into the packet filter's set with the answer's TTL, clamped to
  a floor and a ceiling, before the answer is released.
* Per-client token bucket. A query over the limit is answered REFUSED and
  counted; one ``dns_rate_limited`` event per client and second carries the
  count, so a flood cannot grow the log without bound.
* Every processed query is a ``dns_query`` event (SCHEMA.md) with the extra
  keys ``rcode``, ``outcome``, ``proto``, ``ttl``.

Runs without any capability, as its own uid.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
from datetime import datetime, timezone

from dnslib import QTYPE, RCODE, RR, A, DNSRecord

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dnspolicy import AllowList, AnswerRefused, Record, addresses_for, norm_name  # noqa: E402

RUN_ID = os.environ["AIBOM_RUN_ID"]
LOG_PATH = os.path.join(os.environ["AIBOM_TRACE_DIR"], "n", "dns.jsonl")
NFTSET_SOCK = os.environ["AIBOM_NFTSET_SOCK"]
UPSTREAM = os.environ.get("AIBOM_DNS_UPSTREAM", "127.0.0.11")
RATE = float(os.environ.get("AIBOM_DNS_RATE", "20"))
BURST = float(os.environ.get("AIBOM_DNS_BURST", "100"))
TTL_FLOOR = int(os.environ.get("AIBOM_DNS_TTL_FLOOR", "60"))
TTL_CEILING = int(os.environ.get("AIBOM_DNS_TTL_CEILING", "3600"))
UPSTREAM_TIMEOUT_S = 4.0


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def load_allowlist(path: str) -> AllowList:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return AllowList(data["allow_names"], data.get("allow_suffixes", []))


class EventLog:
    def __init__(self, path: str) -> None:
        self._fh = open(path, "a", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, type_: str, **fields: object) -> None:
        obj = {"schema": 1, "run_id": RUN_ID, "layer": "N", "type": type_, "ts_utc": utc_now(), **fields}
        line = json.dumps(obj, separators=(",", ":")) + "\n"
        with self._lock:
            self._fh.write(line)
            self._fh.flush()


class RateLimiter:
    """Token bucket per client; over-limit queries are counted and reported once a second."""

    def __init__(self, log: EventLog) -> None:
        self._log = log
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}
        self._refused: dict[str, int] = {}
        threading.Thread(target=self._report, daemon=True).start()

    def admit(self, client: str) -> bool:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(client, (BURST, now))
            tokens = min(BURST, tokens + (now - last) * RATE)
            if tokens >= 1.0:
                self._buckets[client] = (tokens - 1.0, now)
                return True
            self._buckets[client] = (tokens, now)
            self._refused[client] = self._refused.get(client, 0) + 1
            return False

    def _report(self) -> None:
        while True:
            time.sleep(1.0)
            with self._lock:
                pending, self._refused = self._refused, {}
            for client, count in pending.items():  # `refused` = queries refused for this client in the last second
                self._log.write("dns_rate_limited", client_ip=client, refused=count)


class SetHelper:
    def __init__(self, path: str) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._fh = None

    def add(self, addrs: list[str], ttl: int) -> None:
        with self._lock:
            if self._fh is None:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(5.0)
                sock.connect(self._path)
                self._fh = sock.makefile("rw", encoding="ascii", newline="\n")
            try:
                self._fh.write(f"ADD {ttl} " + " ".join(addrs) + "\n")
                self._fh.flush()
                answer = self._fh.readline().strip()
            except OSError:
                self._fh = None
                raise
            if answer != "OK":
                raise RuntimeError(f"address-set helper refused: {answer}")


ALLOW = load_allowlist(os.environ["AIBOM_ALLOWLIST"])
LOG = EventLog(LOG_PATH)
LIMITER = RateLimiter(LOG)
HELPER = SetHelper(NFTSET_SOCK)


def resolve_upstream(name: str) -> list[Record]:
    """All records of the upstream answer section for an A query, as plain tuples."""
    query = DNSRecord.question(name + ".", "A")
    answer = DNSRecord.parse(query.send(UPSTREAM, 53, tcp=False, timeout=UPSTREAM_TIMEOUT_S))
    if answer.header.tc:
        answer = DNSRecord.parse(query.send(UPSTREAM, 53, tcp=True, timeout=UPSTREAM_TIMEOUT_S))
    if answer.header.rcode != RCODE.NOERROR:
        return []
    return [Record(str(rr.rname), QTYPE.get(rr.rtype), str(rr.rdata), int(rr.ttl)) for rr in answer.rr]


def answer_query(data: bytes, client: str, proto: str) -> bytes | None:
    try:
        request = DNSRecord.parse(data)
    except Exception:  # dnslib raises several unrelated classes on malformed packets
        LOG.write("dns_malformed", client_ip=client, proto=proto, size=len(data))
        return None
    if request.header.qr or len(request.questions) != 1:
        LOG.write("dns_malformed", client_ip=client, proto=proto, size=len(data))
        return None
    reply = request.reply()
    if not LIMITER.admit(client):
        reply.header.rcode = RCODE.REFUSED
        return reply.pack()

    name = norm_name(str(request.q.qname))
    qtype = QTYPE.get(request.q.qtype)
    answers: list[str] = []
    ttl = None
    if not ALLOW.allows(name):
        reply.header.rcode = RCODE.NXDOMAIN
        outcome = "not_allow_listed"
    elif request.q.qtype != QTYPE.A:
        outcome = "nodata_qtype"  # NOERROR, empty: no AAAA, TXT, HTTPS/SVCB ... is ever forwarded
    else:
        try:
            answers, ttl = addresses_for(name, resolve_upstream(name), TTL_FLOOR, TTL_CEILING)
            if answers:
                HELPER.add(answers, ttl)
        except AnswerRefused as exc:
            answers, outcome = [], f"answer_refused:{exc.reason}"
            reply.header.rcode = RCODE.SERVFAIL
        except (OSError, ValueError) as exc:
            answers, outcome = [], f"upstream_error:{type(exc).__name__}"
            reply.header.rcode = RCODE.SERVFAIL
        except RuntimeError as exc:
            answers, outcome = [], f"address_set_error:{exc}"
            reply.header.rcode = RCODE.SERVFAIL
        else:
            outcome = "answered" if answers else "no_address"
            for addr in answers:  # only address records, owned by the queried name
                reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A(addr), ttl=ttl))
    LOG.write("dns_query", name=name, qtype=qtype, answers=answers, client_ip=client,
              rcode=RCODE.get(reply.header.rcode), outcome=outcome, proto=proto, ttl=ttl)  # fmt: skip
    packed = reply.pack()
    if proto == "udp" and len(packed) > 512:
        packed = reply.truncate().pack()
    return packed


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        out = answer_query(data, self.client_address[0], "udp")
        if out is not None:
            sock.sendto(out, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5.0)
        try:
            for _ in range(16):
                header = self._read(2)
                if header is None:
                    return
                (length,) = struct.unpack("!H", header)
                data = self._read(length)
                if data is None:
                    return
                out = answer_query(data, self.client_address[0], "tcp")
                if out is None:
                    return
                self.request.sendall(struct.pack("!H", len(out)) + out)
        except OSError:
            return

    def _read(self, n: int) -> bytes | None:
        buf = b""
        while len(buf) < n:
            chunk = self.request.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf


class UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    udp = UDPServer(("0.0.0.0", 53), UDPHandler)
    tcp = TCPServer(("0.0.0.0", 53), TCPHandler)
    threading.Thread(target=udp.serve_forever, daemon=True).start()
    print(f"resolver: listening on 0.0.0.0:53, upstream {UPSTREAM}, rate {RATE}/s burst {BURST}, "
          f"ttl [{TTL_FLOOR}, {TTL_CEILING}] s", flush=True)  # fmt: skip
    tcp.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
