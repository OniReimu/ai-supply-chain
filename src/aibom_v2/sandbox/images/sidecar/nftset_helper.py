"""Packet-filter helper of the aibom sidecar.

The only long-lived process that holds CAP_NET_ADMIN. Two duties.

1. Address set. It accepts, on a Unix
stream socket that only the resolver's group can connect to, lines of the form
``ADD <ttl> <ipv4> [<ipv4> ...]`` and puts global unicast IPv4 addresses into the
nftables set ``inet aibom allowed4`` with a timeout of ttl plus a short grace, so an
address stops being admitted once the DNS answer that named it has expired. It answers ``OK`` once the kernel has the
elements, so the resolver can release its DNS answer only after the packet
filter admits the addresses. Anything that is not a global IPv4 address is
refused: a compromised resolver cannot open the filter towards the host,
private ranges or link-local addresses.

2. Download budget. The kernel here has no nftables quota module, so once a
second it reads the byte counter ``ext_in`` (everything arriving on the
external interface). When the counter passes ``AIBOM_PKT_BUDGET_BYTES`` it adds
0.0.0.0/0 to the set ``budget_exceeded``, which makes the filter drop all
further inbound packets, and writes the UTC time to ``budget_exceeded`` next to
its socket, where the harness reads it.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

GRACE_S = int(os.environ.get("AIBOM_DNS_TTL_GRACE", "30"))
MAX_TTL_S = 86400
MAX_PER_REQUEST = 64


def set_elements(addrs: list[str], timeout_s: int, known: dict[str, float]) -> None:
    """Put the addresses in the set with a fresh timeout (the kernel here cannot update one in place)."""
    now = time.monotonic()
    live = [a for a in addrs if known.get(a, 0.0) > now + 1.0]
    elements = ", ".join(f"{a} timeout {timeout_s}s" for a in addrs)
    script = f"add element inet aibom allowed4 {{ {elements} }}\n"
    if live:  # one transaction: no instant at which a live address is missing
        script = f"delete element inet aibom allowed4 {{ {', '.join(live)} }}\n" + script
    proc = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True)
    if proc.returncode != 0 and live:  # an element expired between our clock and the kernel's: add only
        proc = subprocess.run(["nft", "add", "element", "inet", "aibom", "allowed4", "{ " + elements + " }"],
                              text=True, capture_output=True)  # fmt: skip
    if proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, "nft", stderr=proc.stderr)
    for a in addrs:
        known[a] = now + timeout_s


def handle_line(line: str, known: dict[str, float]) -> str:
    parts = line.split()
    if len(parts) < 3 or parts[0] != "ADD" or len(parts) > MAX_PER_REQUEST + 2 or not parts[1].isdigit():
        return "ERR syntax"
    ttl = int(parts[1])
    if not 1 <= ttl <= MAX_TTL_S:
        return "ERR ttl"
    wanted: list[str] = []
    for raw in parts[2:]:
        try:
            addr = ipaddress.IPv4Address(raw)
        except ValueError:
            return "ERR not-ipv4"
        if not addr.is_global or addr.is_multicast:
            return "ERR not-global"
        if str(addr) not in wanted:
            wanted.append(str(addr))
    try:
        set_elements(wanted, ttl + GRACE_S, known)
    except subprocess.CalledProcessError as exc:
        print(f"nftset_helper: nft failed with status {exc.returncode}: {exc.stderr}", file=sys.stderr, flush=True)
        return "ERR nft"
    return "OK"


def watch_budget(budget: int, marker: str) -> None:
    while True:
        time.sleep(1.0)
        out = subprocess.run(
            ["nft", "-j", "list", "counter", "inet", "aibom", "ext_in"], check=True, capture_output=True, text=True
        ).stdout
        used = next(o["counter"]["bytes"] for o in json.loads(out)["nftables"] if "counter" in o)
        if used > budget:
            subprocess.run(["nft", "add", "element", "inet", "aibom", "budget_exceeded", "{ 0.0.0.0/0 }"], check=True)
            stamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
            with open(marker, "w", encoding="ascii") as fh:
                fh.write(json.dumps({"exceeded_utc": stamp, "bytes": used, "budget": budget}) + "\n")
            print(f"nftset_helper: download budget exceeded at {stamp}: {used} > {budget}", file=sys.stderr, flush=True)
            return


def serve(path: str) -> None:
    if os.path.exists(path):
        os.unlink(path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o117)
    try:
        srv.bind(path)  # 0660, group = the resolver's: nobody else can connect
    finally:
        os.umask(old)
    srv.listen(4)
    known: dict[str, float] = {}
    while True:
        conn, _ = srv.accept()
        with conn, conn.makefile("rw", encoding="ascii", errors="replace", newline="\n") as fh:
            for line in fh:
                fh.write(handle_line(line.strip(), known) + "\n")
                fh.flush()


if __name__ == "__main__":
    def _watch() -> None:
        try:
            watch_budget(int(os.environ["AIBOM_PKT_BUDGET_BYTES"]), os.path.join(os.path.dirname(sys.argv[1]), "budget_exceeded"))
        except BaseException as exc:  # a dead watcher would silently end budget enforcement: take the sidecar down
            print(f"nftset_helper: budget watcher failed: {exc!r}", file=sys.stderr, flush=True)
            os._exit(72)

    threading.Thread(target=_watch, daemon=True).start()
    serve(sys.argv[1])
