"""Name and answer policy of the sidecar: pure functions, standard library only.

Shared by the resolver and the SNI pass-through; unit-tested without Docker.

Allow-list. ``allow_names`` are exact names. ``allow_suffixes`` exist only for
the operator-controlled domains built into the harness; a recipe can add exact
names and nothing else (enforced by recipe validation and again by the harness
when it writes the allow-list file).

Answers. The client asked for the A records of one allow-listed name. The
upstream answer may reach the addresses through a CNAME chain; the chain is
followed here and never shown to the client. An answer is refused when it
contains a record that is not on the chain from the queried name (an unrelated
owner name, a second chain, an address for another name), a record type other
than A or CNAME, a loop, or an address that is not global unicast.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable, NamedTuple

NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_")
MAX_CHAIN = 8


class AnswerRefused(Exception):
    """The upstream answer is not acceptable; ``reason`` goes to the log."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Record(NamedTuple):
    name: str
    rtype: str  # "A" | "CNAME" | anything else, as text
    data: str
    ttl: int


def norm_name(name: str) -> str:
    n = (name or "").strip().lower()
    return n[:-1] if n.endswith(".") and not n.endswith("..") else n


def valid_name(name: str) -> bool:
    return bool(name) and len(name) <= 253 and set(name) <= NAME_CHARS and ".." not in name and not name.startswith((".", "-"))


class AllowList:
    def __init__(self, names: Iterable[str], suffixes: Iterable[str] = ()) -> None:
        self.names = frozenset(norm_name(n) for n in names)
        self.suffixes = tuple(norm_name(s).lstrip("*").lstrip(".") for s in suffixes)
        if "" in self.names or "" in self.suffixes:
            raise ValueError("empty entry in allow-list")

    def allows(self, name: str) -> bool:
        name = norm_name(name)
        if not valid_name(name):
            return False
        return name in self.names or any(name == s or name.endswith("." + s) for s in self.suffixes)


def clamp_ttl(ttl: int, floor: int, ceiling: int) -> int:
    return max(floor, min(ceiling, int(ttl)))


def addresses_for(qname: str, records: Iterable[Record], floor: int, ceiling: int) -> tuple[list[str], int]:
    """Addresses of ``qname`` and the TTL to give them, or :class:`AnswerRefused`.

    Every record must lie on the single CNAME chain that starts at ``qname``.
    The TTL is the smallest on the chain, clamped to [floor, ceiling].
    """
    qname = norm_name(qname)
    records = [Record(norm_name(r.name), r.rtype, r.data, r.ttl) for r in records]
    for r in records:
        if r.rtype not in ("A", "CNAME"):
            raise AnswerRefused(f"unexpected_record_type:{r.rtype}")
    cnames: dict[str, Record] = {}
    for r in records:
        if r.rtype == "CNAME":
            if r.name in cnames:
                raise AnswerRefused("duplicate_cname")
            cnames[r.name] = r
    chain = [qname]
    ttls: list[int] = []
    while chain[-1] in cnames:
        step = cnames.pop(chain[-1])
        target = norm_name(step.data)
        if target in chain or len(chain) > MAX_CHAIN or not valid_name(target):
            raise AnswerRefused("cname_loop_or_invalid")
        chain.append(target)
        ttls.append(step.ttl)
    if cnames:
        raise AnswerRefused("unrelated_cname")
    owner = chain[-1]
    addresses: list[str] = []
    for r in records:
        if r.rtype != "A":
            continue
        if r.name != owner:
            raise AnswerRefused("unrelated_address_record")
        try:
            addr = ipaddress.IPv4Address(r.data)
        except ValueError:
            raise AnswerRefused("malformed_address") from None
        if not addr.is_global or addr.is_multicast:
            raise AnswerRefused("non_global_address")
        if str(addr) not in addresses:
            addresses.append(str(addr))
        ttls.append(r.ttl)
    if not addresses:
        return [], clamp_ttl(0, floor, ceiling)
    return addresses, clamp_ttl(min(ttls), floor, ceiling)


def parse_sni(data: bytes) -> tuple[str, str | None]:
    """Inspect the start of a TCP stream that should be a TLS ClientHello.

    Returns ``(status, name)`` with status one of ``"need_more"`` (not enough
    bytes yet), ``"ok"`` (name is the SNI host name), ``"no_sni"``, ``"ech"``
    (an Encrypted Client Hello extension is present), ``"not_tls"``.
    Handles a ClientHello split over several TLS records.
    """
    hello = b""
    pos = 0
    while True:
        if len(data) - pos < 5:
            return ("need_more", None) if _plausible_tls(data) else ("not_tls", None)
        ctype, major, length = data[pos], data[pos + 1], int.from_bytes(data[pos + 3 : pos + 5], "big")
        if ctype != 22 or major != 3 or length == 0 or length > 16384 + 256:
            return "not_tls", None
        if len(data) - pos - 5 < length:
            return "need_more", None
        hello += data[pos + 5 : pos + 5 + length]
        pos += 5 + length
        if len(hello) >= 4:
            if hello[0] != 1:
                return "not_tls", None
            body_len = int.from_bytes(hello[1:4], "big")
            if len(hello) >= 4 + body_len:
                return _sni_from_hello(hello[4 : 4 + body_len])
        if len(hello) > 65536:
            return "not_tls", None


def _plausible_tls(data: bytes) -> bool:
    return len(data) == 0 or (data[0] == 22 and (len(data) < 2 or data[1] == 3))


def _sni_from_hello(body: bytes) -> tuple[str, str | None]:
    try:
        pos = 2 + 32  # version, random
        pos += 1 + body[pos]  # session id
        pos += 2 + int.from_bytes(body[pos : pos + 2], "big")  # cipher suites
        pos += 1 + body[pos]  # compression methods
        if pos == len(body):
            return "no_sni", None
        end = pos + 2 + int.from_bytes(body[pos : pos + 2], "big")
        pos += 2
        if end > len(body):
            return "not_tls", None
        name: str | None = None
        while pos + 4 <= end:
            etype = int.from_bytes(body[pos : pos + 2], "big")
            elen = int.from_bytes(body[pos + 2 : pos + 4], "big")
            ext = body[pos + 4 : pos + 4 + elen]
            if len(ext) != elen:
                return "not_tls", None
            pos += 4 + elen
            if etype in (0xFE0D, 0xFE0A, 0xFE09, 0xFE08, 0xFFCE):  # encrypted_client_hello and its drafts / ESNI
                return "ech", None
            if etype == 0:
                if name is not None or len(ext) < 5:
                    return "not_tls", None
                list_len = int.from_bytes(ext[0:2], "big")
                ntype, nlen = ext[2], int.from_bytes(ext[3:5], "big")
                if list_len != len(ext) - 2 or ntype != 0 or nlen != len(ext) - 5:
                    return "not_tls", None  # exactly one host_name entry, nothing else
                name = ext[5:].decode("ascii")
        if name is None:
            return "no_sni", None
        name = norm_name(name)
        return ("ok", name) if valid_name(name) else ("not_tls", None)
    except (IndexError, UnicodeDecodeError):
        return "not_tls", None


def parse_http_host(data: bytes) -> tuple[str, str | None]:
    """Host of the first HTTP/1.x request in ``data``: ``("ok", host)``, ``("need_more", None)`` or ``("bad", None)``."""
    end = data.find(b"\r\n\r\n")
    if end < 0:
        return ("need_more", None) if len(data) < 16384 else ("bad", None)
    lines = data[:end].split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) != 3 or not parts[2].startswith(b"HTTP/1.") or not parts[1].startswith(b"/"):
        return "bad", None  # absolute-form (proxy style) request targets are refused
    hosts = [ln.split(b":", 1)[1].strip() for ln in lines[1:] if ln.lower().startswith(b"host:")]
    if len(hosts) != 1:
        return "bad", None
    try:
        host = hosts[0].decode("ascii")
    except UnicodeDecodeError:
        return "bad", None
    if host.endswith(":80"):
        host = host[:-3]
    host = norm_name(host)
    return ("ok", host) if valid_name(host) and ":" not in host else ("bad", None)
