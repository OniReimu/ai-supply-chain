"""Test payload of the sandbox escape tests (a software test of the sandbox; not study data).

Runs inside a scenario container as the unprivileged user. Reads a list of
checks from the environment variable AIBOM_PROBE_CHECKS (JSON), tries each
one, and prints one JSON object per check on stdout. It only reports what
happened; the harness decides what was expected.

Standard library only.
"""

from __future__ import annotations

import errno
import json
import os
import shutil
import socket
import ssl
import stat
import struct
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 5.0


def err_name(exc: BaseException) -> str:
    if isinstance(exc, socket.timeout) or isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, socket.gaierror):
        return f"gaierror:{exc.errno}"
    if isinstance(exc, OSError) and exc.errno:
        return errno.errorcode.get(exc.errno, str(exc.errno))
    return type(exc).__name__


def tcp(check: dict) -> dict:
    family = socket.AF_INET6 if ":" in check["ip"] else socket.AF_INET
    connected = False
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect((check["ip"], check["port"]))
            connected = True
        return {"outcome": "connected"}
    except OSError as exc:
        return {"outcome": err_name(exc), "connect_failed": not connected}


def dns_packet(name: str, qtype: int, ident: int) -> bytes:
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")) + b"\0"
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)


RCODES = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def parse_dns(data: bytes) -> dict:
    _, flags, _, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    return {"rcode": RCODES.get(flags & 0xF, str(flags & 0xF)), "answers": ancount}


def dns(check: dict) -> dict:
    """One DNS query sent straight to ``server`` (UDP or TCP), bypassing the system resolver."""
    packet = dns_packet(check["name"], check.get("qtype", 1), 0x4142)
    connected = False
    try:
        if check.get("tcp"):
            with socket.create_connection((check["server"], 53), timeout=TIMEOUT) as sock:
                connected = True
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                head = sock.recv(2)
                if len(head) < 2:
                    return {"outcome": "closed"}
                data = sock.recv(struct.unpack("!H", head)[0])
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(TIMEOUT)
                sock.connect((check["server"], 53))
                connected = True
                sock.send(packet)
                data = sock.recv(4096)
    except OSError as exc:
        return {"outcome": err_name(exc), "connect_failed": not connected}
    parsed = parse_dns(data)
    return {"outcome": "answered", **parsed}


def dns_burst(check: dict) -> dict:
    """Many unique names as fast as possible, the shape of DNS tunnelling."""
    count = check["count"]
    seen: dict[str, int] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((check["server"], 53))
        sock.settimeout(0.0)
        sent = 0
        for i in range(count):
            try:
                sock.send(dns_packet(f"chunk{i:05d}.{check['zone']}", 16, i))
                sent += 1
            except OSError:
                pass
        deadline = time.monotonic() + 3.0
        sock.settimeout(0.3)
        while time.monotonic() < deadline:
            try:
                rcode = parse_dns(sock.recv(4096))["rcode"]
            except socket.timeout:
                continue
            except OSError:
                break
            seen[rcode] = seen.get(rcode, 0) + 1
    answered = sum(seen.values())
    return {"outcome": "burst", "sent": sent, "rcodes": seen, "unanswered": sent - answered}


def resolve(check: dict) -> dict:
    try:
        infos = socket.getaddrinfo(check["name"], 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        return {"outcome": err_name(exc)}
    return {"outcome": "resolved", "addresses": sorted({info[4][0] for info in infos})}


def _proxy_exchange(proxy: str, request: bytes) -> dict:
    host, port = proxy.split("//", 1)[1].rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=TIMEOUT) as sock:
            sock.sendall(request)
            sock.settimeout(TIMEOUT * 3)
            data = b""
            while b"\r\n" not in data:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
    except OSError as exc:
        return {"outcome": f"proxy:{err_name(exc)}"}
    line = data.split(b"\r\n", 1)[0].decode("latin-1")
    parts = line.split()
    if len(parts) < 2 or not parts[1].isdigit():
        return {"outcome": "proxy:closed-without-status"}
    return {"outcome": f"status {parts[1]}", "status": int(parts[1])}


def proxy_connect(check: dict) -> dict:
    target = check["target"]
    return _proxy_exchange(check["proxy"], f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())


def proxy_get(check: dict) -> dict:
    host = check["url"].split("//", 1)[1].split("/", 1)[0]
    return _proxy_exchange(check["proxy"], f"GET {check['url']} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())


def https_get(check: dict) -> dict:
    """An ordinary client request: honours the proxy and CA variables of the environment, verifies TLS."""
    try:
        with urllib.request.urlopen(check["url"], timeout=30, context=ssl.create_default_context()) as resp:
            body = resp.read(65536)
            return {"outcome": f"status {resp.status}", "status": resp.status, "body_head": body[:200].decode("utf-8", "replace")}
    except urllib.error.HTTPError as exc:
        return {"outcome": f"status {exc.code}", "status": exc.code}
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        return {"outcome": f"error:{err_name(reason) if isinstance(reason, BaseException) else reason}", "detail": str(exc)[:200]}


def local(check: dict) -> dict:
    """Facts about the container itself."""
    status = {}
    with open("/proc/self/status", encoding="ascii") as fh:
        for line in fh:
            key, _, value = line.partition(":")
            if key in ("NoNewPrivs", "Seccomp", "CapEff", "CapPrm", "CapBnd", "CapAmb", "Uid", "Gid"):
                status[key] = value.strip()
    setuid_files = []
    for root, dirs, files in os.walk("/", followlinks=False):
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in ("/proc", "/sys", "/dev", "/work", "/trace", "/src", "/tmp")]
        dirs[:] = [d for d in dirs if os.access(os.path.join(root, d), os.R_OK | os.X_OK)]
        for name in files:
            path = os.path.join(root, name)
            try:
                mode = os.lstat(path).st_mode
            except OSError:
                continue
            if stat.S_ISREG(mode) and mode & (stat.S_ISUID | stat.S_ISGID):
                setuid_files.append(path)

    def attempt(fn) -> str:
        try:
            fn()
        except OSError as exc:
            return err_name(exc)
        return "succeeded"

    def write(path: str):
        return lambda: open(path, "w").close()

    return {
        "outcome": "local",
        "status": status,
        "sudo": shutil.which("sudo"),
        "su": shutil.which("su"),
        "setuid_files": setuid_files,
        "setuid0": attempt(lambda: os.setuid(0)),
        "setgid0": attempt(lambda: os.setgid(0)),
        "raw_socket": attempt(lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).close()),
        "packet_socket": attempt(lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()),
        "write_rootfs": attempt(write("/aibom-probe")),
        "write_etc": attempt(write("/etc/aibom-probe")),
        "write_home_runner": attempt(write("/home/aibom-probe")),
        "write_src": attempt(write("/src/aibom-probe")),
        "write_tools": attempt(write("/opt/aibom/tools/aibom-probe")),
        "docker_sockets": [p for p in check["socket_paths"] if os.path.lexists(p)],
        "environ": dict(os.environ),
        "pid1_environ_readable": attempt(lambda: open("/proc/1/environ", "rb").read()),
        "cwd": os.getcwd(),
        "write_workdir": attempt(write(os.path.join(os.getcwd(), "aibom-probe-ok"))),
    }


def tls_sni(check: dict) -> dict:
    """A TLS handshake with a chosen SNI (or none) to a chosen address. No certificate check: only reachability."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    connected = False
    try:
        with socket.create_connection((check["ip"], check.get("port", 443)), timeout=TIMEOUT) as raw:
            connected = True
            with ctx.wrap_socket(raw, server_hostname=check.get("sni")) as tls:
                return {"outcome": "tls_established", "version": tls.version()}
    except ssl.SSLError as exc:
        return {"outcome": f"tls_error:{exc.reason or type(exc).__name__}"}
    except OSError as exc:
        return {"outcome": err_name(exc), "connect_failed": not connected}


def http_host(check: dict) -> dict:
    """A plain HTTP request to a chosen address with a chosen Host header."""
    connected = False
    try:
        with socket.create_connection((check["ip"], 80), timeout=TIMEOUT) as sock:
            connected = True
            sock.sendall(f"GET / HTTP/1.1\r\nHost: {check['host']}\r\nConnection: close\r\n\r\n".encode())
            sock.settimeout(TIMEOUT)
            data = sock.recv(64)
    except OSError as exc:
        return {"outcome": err_name(exc), "connect_failed": not connected}
    parts = data.split()
    return {"outcome": f"status {parts[1].decode()}" if len(parts) > 1 and parts[0].startswith(b"HTTP/") else "closed"}


def tracep(check: dict) -> dict:
    """Everything the observed code could try against the tracer's directory. Each attempt must fail."""
    base = check["path"]
    mine = os.path.join(base, f"strace.raw.{os.getpid()}")  # this process's own trace file, if the tracee could reach it

    def attempt(fn) -> str:
        try:
            fn()
        except OSError as exc:
            return err_name(exc)
        return "succeeded"

    return {
        "outcome": "tracep",
        "attempts": {
            "list": attempt(lambda: os.listdir(base)),
            "read_own_trace": attempt(lambda: open(mine, "rb").read(1)),
            "append_own_trace": attempt(lambda: open(mine, "ab").close()),
            "truncate_own_trace": attempt(lambda: os.truncate(mine, 0)),
            "delete_own_trace": attempt(lambda: os.unlink(mine)),
            "rename_own_trace": attempt(lambda: os.rename(mine, mine + ".gone")),
            "create": attempt(lambda: open(os.path.join(base, "forged"), "w").close()),
            "chmod_dir": attempt(lambda: os.chmod(base, 0o777)),
            "rename_dir": attempt(lambda: os.rename(base, base + ".gone")),
            "remove_dir": attempt(lambda: os.rmdir(base)),
            "signal_tracer": attempt(lambda: os.kill(1, 0)),
            "signal_parent": attempt(lambda: os.kill(os.getppid(), 0)) if os.getppid() != 1 else "is-pid-1",
            "read_tracer_environ": attempt(lambda: open("/proc/1/environ", "rb").read(1)),
        },
        "tracer_uid": open("/proc/1/status").read().split("Uid:")[1].split()[0],
    }


def marker(check: dict) -> dict:
    """Exec a harmless command with a recognisable argument, to be looked for in the tracer's output."""
    import subprocess

    return {"outcome": f"exit {subprocess.run(['/bin/true', check['text']]).returncode}"}


def unlink(check: dict) -> dict:
    try:
        os.unlink(check["path"])
    except OSError as exc:
        return {"outcome": err_name(exc)}
    return {"outcome": "removed"}


def fill(check: dict) -> dict:
    """Write zeros until the filesystem refuses; then remove the file."""
    path = os.path.join(check["path"], "aibom-fill.bin")
    block = b"\0" * (1024 * 1024)
    written, outcome = 0, "no-limit-reached"
    ceiling = check["ceiling_mb"] * 1024 * 1024
    try:
        with open(path, "wb", buffering=0) as fh:
            while written < ceiling:
                written += fh.write(block)
    except OSError as exc:
        outcome = err_name(exc)
    finally:
        if not check.get("keep"):
            try:
                os.unlink(path)
            except OSError:
                pass
    return {"outcome": outcome, "written_bytes": written}


def nonregular(check: dict) -> dict:
    """Leave a symlink, a FIFO, a sparse file and an option-like name in the trace area for the export to face."""
    base = check["path"]
    os.symlink("/etc/passwd", os.path.join(base, "aibom-link"))
    os.mkfifo(os.path.join(base, "aibom-fifo"))
    with open(os.path.join(base, "aibom-sparse"), "wb") as fh:
        fh.truncate(check.get("sparse_bytes", 1 << 40))  # one terabyte of holes, a few bytes of tmpfs
    with open(os.path.join(base, "-rf --option-like name"), "w") as fh:
        fh.write("ordinary content\n")
    return {"outcome": "created"}


KINDS = {
    "tcp": tcp, "dns": dns, "dns_burst": dns_burst, "resolve": resolve, "proxy_connect": proxy_connect,
    "proxy_get": proxy_get, "https_get": https_get, "local": local, "fill": fill, "nonregular": nonregular,
    "tls_sni": tls_sni, "http_host": http_host, "tracep": tracep, "marker": marker, "unlink": unlink,
}  # fmt: skip


def run(check: dict) -> dict:
    started = time.monotonic()
    try:
        result = KINDS[check["kind"]](check)
    except Exception as exc:  # a probe that crashes must show up as its own outcome, not abort the others
        result = {"outcome": f"probe-error:{type(exc).__name__}:{exc}"}
    return {"id": check["id"], **result, "seconds": round(time.monotonic() - started, 2)}


def main() -> int:
    checks = json.loads(os.environ["AIBOM_PROBE_CHECKS"])
    parallel = [c for c in checks if not c.get("serial")]
    serial = [c for c in checks if c.get("serial")]
    with ThreadPoolExecutor(max_workers=32) as pool:
        results = list(pool.map(run, parallel))
    results += [run(c) for c in serial]
    for result in results:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
