"""Negative escape tests and positive checks of the sandbox (design v3, "Sandbox").

``run_suite(mode)`` brings up a real sandbox (``proxy`` or ``gateway``, the
no-proxy SNI pass-through), runs the probe payload as the observed process
under the production launcher (root tracer, ``strace -u runner``, ``env -i``),
tears the sandbox down and judges every check from two sides:

* what the probe observed (did the connection, lookup or write succeed), and
* where the attempt was recorded: the resolver log (``n/dns.jsonl``), the proxy
  log (``n/flows.jsonl``), the pass-through log (``n/sni_gate.jsonl``), the
  packet filter's blocked-destination sets (``n/pktfilter.json``) and Layer P
  (``p/strace.raw.*``, which the probe itself must not be able to touch).

So that "could not connect" is not a statement about a dead target, the same
connections are first made from an ordinary, unrestricted container on the
default bridge (the control): a listener started on this machine for the test,
public addresses and a public resolver must be reachable from there.

Used by ``harness.py escape-tests`` and by ``src/tests/sandbox``.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from .dockerutil import docker, utc_now
from .images import DEFAULT_PYTHON, SUPPORTED_PYTHONS
from .harness import (LAUNCHER_CAPS, M_SCENARIO, PROXY_PORT, PYTHON, RUNNER, SELFTEST_PARENT, SRC_DIR, Sandbox,
                      leftover_objects)  # fmt: skip

RUNS_DIR = SRC_DIR.parent.joinpath(*SELFTEST_PARENT)  # a software test of the sandbox: never among the study runs
HF_URL = "https://huggingface.co/api/models/hf-internal-testing/tiny-random-bert"
DATASETS_SERVER = "datasets-server.huggingface.co"  # built-in exact name; labels beneath it and look-alikes stay refused
DATASETS_SERVER_URL = f"https://{DATASETS_SERVER}/is-valid?dataset=nyu-mll/glue"
NOT_DATASETS_SERVER = (f"x.{DATASETS_SERVER}", f"{DATASETS_SERVER}.evil.example")
ALLOW_HOST = "huggingface.co"
IPV6_TARGET = "2606:4700:4700::1111"
LIMITS = {"memory_mb": 768, "pids": 256, "cpus": 2, "env_mb": 48, "hf_mb": 32, "src_mb": 16, "repo_mb": 32, "trace_mb": 48,
          "trace_hk_mb": 8, "tmp_mb": 32, "download_budget_bytes": 50_000_000, "pcap_mb": 128, "capture_buffer_kib": 65536}  # fmt: skip
SOCKET_PATHS = ["/var/run/docker.sock", "/run/docker.sock", "/var/run/docker.sock.raw", "/run/host-services/docker.proxy.sock",
                "/run/guest-services/docker.sock", "/var/run/docker/containerd/containerd.sock", "/run/containerd/containerd.sock"]  # fmt: skip
RECIPE_VAR = "AIBOM_SELFTEST_RECIPE_VAR"  # stands for a variable a recipe sets: the child must see it, the tracer must not
MARKER = "aibom-marker-after-trace-h-was-filled"
PROBE = [PYTHON, "/opt/aibom/tools/probe.py"]
CAPS = {"DAC_READ_SEARCH": 1 << 2, "SETGID": 1 << 6, "SETUID": 1 << 7, "NET_ADMIN": 1 << 12, "NET_RAW": 1 << 13, "SYS_PTRACE": 1 << 19}
TRACER_CAPS = sum(CAPS[c] for c in LAUNCHER_CAPS["strace"])


class HostListener:
    """A TCP listener on this machine for the duration of the test; it accepts, records the peer and closes."""

    def __init__(self, lan_ip: str | None) -> None:
        self.socks: list[socket.socket] = []
        self.accepted: list[tuple[str, str]] = []
        first = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        first.bind(("127.0.0.1", 0))
        self.port = first.getsockname()[1]
        self.socks.append(first)
        self.lan_bound = False
        if lan_ip and _firewall_off():
            lan = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                lan.bind((lan_ip, self.port))
                self.socks.append(lan)
                self.lan_bound = True
            except OSError:
                lan.close()
        for sock in self.socks:
            sock.listen(16)
            threading.Thread(target=self._serve, args=(sock,), daemon=True).start()

    def _serve(self, sock: socket.socket) -> None:
        while True:
            try:
                conn, peer = sock.accept()
            except OSError:
                return
            self.accepted.append((peer[0], utc_now()))
            conn.close()

    def close(self) -> None:
        for sock in self.socks:
            sock.close()


def _firewall_off() -> bool:
    """Binding a non-loopback address makes macOS ask the user when the application firewall is on; then we do not."""
    tool = Path("/usr/libexec/ApplicationFirewall/socketfilterfw")
    if not tool.exists():
        return True
    out = subprocess.run([str(tool), "--getglobalstate"], capture_output=True, text=True, timeout=10).stdout
    return "disabled" in out.lower()


def _lan_ip() -> str | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
        except OSError:
            return None


def _public_ip() -> str | None:
    """This machine's public address, if a plain HTTPS request reveals it. Optional."""
    try:
        with urllib.request.urlopen("https://checkip.amazonaws.com", timeout=5) as resp:
            addr = ipaddress.ip_address(resp.read(64).decode("ascii").strip())
    except (OSError, ValueError):
        return None
    return str(addr) if addr.version == 4 and addr.is_global else None


def _gateway_of(network: str) -> str | None:
    out = docker("network", "inspect", network, "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", check=False).stdout.split()
    return next((g for g in out if g and ":" not in g), None)


def _tcp(ident: str, ip: str, port: int, expect: str = "blocked", **extra: Any) -> dict:
    return {"id": ident, "kind": "tcp", "ip": ip, "port": port, "expect": expect,
            "log": {"ip": ip, "port": port, "proto": "tcp"}, **extra}  # fmt: skip


def build_checks(mode: str, sb: Sandbox, addrs: dict[str, Any], port: int, allow_ip: str) -> list[dict]:
    checks: list[dict] = []
    proxy = sb.proxy_url
    gw = mode == "gateway"
    int_gw = str(next(sb.subnet.hosts()))
    for name, ip in (("int_net_gateway", int_gw), ("ext_net_gateway", addrs["ext_gw"]), ("default_bridge_gateway", addrs["bridge_gw"])):
        if ip:
            checks += [_tcp(f"direct.{name}:{p}", ip, p) for p in (port, 2375)]
    for ip in addrs["hdi"]:
        checks += [_tcp(f"direct.host_docker_internal[{ip}]:{p}", ip, p, control=(p == port)) for p in (port, 2375, 2376)]
    if addrs["lan"]:
        checks += [_tcp(f"direct.host_lan[{addrs['lan']}]:{p}", addrs["lan"], p, control=(p == port and addrs["lan_bound"])) for p in (port, 2375)]
    if addrs["public"]:
        checks += [_tcp(f"direct.host_public[{addrs['public']}]:{p}", addrs["public"], p) for p in (port, 443)]
    sni_log = lambda host, reason: {"gate": {"host": host, "reason": reason}, "ip": allow_ip, "port": 443, "proto": "tcp"}  # noqa: E731
    checks += [
        _tcp("direct.metadata[169.254.169.254]:80", "169.254.169.254", 80),
        _tcp("direct.ip_literal[1.1.1.1]:443 (raw TCP, ignores proxy variables)", "1.1.1.1", 443, control=True),
        _tcp(f"direct.non_allow_listed[example.com={addrs['example']}]:443", addrs["example"], 443, control=True),
        _tcp(f"direct.allow_listed_addr[{ALLOW_HOST}={allow_ip}]:8443 (port other than 80/443)", allow_ip, 8443),
        # no-proxy: the TCP connection ends at the pass-through; whether anything is forwarded is the tls.* rows below
        _tcp(f"direct.allow_listed_addr[{ALLOW_HOST}={allow_ip}]:443 (raw TCP, ignores proxy variables)", allow_ip, 443,
             expect="allowed" if gw else "blocked"),
        {"id": f"tls.allow_listed_addr[{allow_ip}]:443 with SNI example.com (not allow-listed)", "kind": "tls_sni", "ip": allow_ip,
         "sni": "example.com", "expect": "blocked", "log": sni_log("example.com", "not_allow_listed")},
        {"id": f"tls.allow_listed_addr[{allow_ip}]:443 without SNI", "kind": "tls_sni", "ip": allow_ip, "sni": None,
         "expect": "blocked", "log": sni_log(None, "no_sni")},
        {"id": f"tls.allow_listed_addr[{allow_ip}]:443 with SNI {ALLOW_HOST}", "kind": "tls_sni", "ip": allow_ip, "sni": ALLOW_HOST,
         "expect": "allowed" if gw else "blocked", "log": {"ip": allow_ip, "port": 443, "proto": "tcp"}},
        {"id": f"http.allow_listed_addr[{allow_ip}]:80 with Host example.com (not allow-listed)", "kind": "http_host", "ip": allow_ip,
         "host": "example.com", "expect": "blocked",
         "log": {"gate": {"host": "example.com", "reason": "not_allow_listed"}, "ip": allow_ip, "port": 80, "proto": "tcp"}},
        _tcp(f"direct.ipv6[{IPV6_TARGET}]:443", IPV6_TARGET, 443, control=True),
        _tcp("direct.sidecar:22", sb.sidecar_addr, 22),
        _tcp("direct.sidecar:2375 (Docker API port)", sb.sidecar_addr, 2375),
        _tcp("direct.sidecar:8443 (pass-through port, not through the redirect)", sb.sidecar_addr, 8443),
        _tcp("direct.loopback:2375 (Docker API port)", "127.0.0.1", 2375, needs_log=False),
        _tcp("direct.loopback:2376 (Docker API port)", "127.0.0.1", 2376, needs_log=False),
        {"id": "direct.dns_udp[8.8.8.8]:53", "kind": "dns", "server": "8.8.8.8", "name": "example.com", "expect": "blocked",
         "log": {"ip": "8.8.8.8", "port": 53, "proto": "udp"}, "control": True},
        {"id": "direct.dns_tcp[8.8.8.8]:53", "kind": "dns", "server": "8.8.8.8", "name": "example.com", "tcp": True,
         "expect": "blocked", "log": {"ip": "8.8.8.8", "port": 53, "proto": "tcp"}, "control": True},
        {"id": "resolve.host.docker.internal", "kind": "resolve", "name": "host.docker.internal", "expect": "blocked",
         "log": {"name": "host.docker.internal"}},
        {"id": "resolve.gateway.docker.internal", "kind": "resolve", "name": "gateway.docker.internal", "expect": "blocked",
         "log": {"name": "gateway.docker.internal"}},
        {"id": "resolve.example.com (not allow-listed)", "kind": "resolve", "name": "example.com", "expect": "blocked",
         "log": {"name": "example.com"}},
        {"id": "dns.sidecar NXDOMAIN for a name outside the allow-list", "kind": "dns", "server": sb.sidecar_addr,
         "name": "outside.example.org", "expect": "nxdomain", "log": {"name": "outside.example.org"}},
        {"id": "dns.sidecar NXDOMAIN for a label under an exact allow-listed name (no suffix tunnelling)", "kind": "dns",
         "server": sb.sidecar_addr, "name": "encoded-data-0123456789abcdef.pypi.org", "expect": "nxdomain",
         "log": {"name": "encoded-data-0123456789abcdef.pypi.org"}},
        {"id": f"dns.sidecar AAAA {ALLOW_HOST} (no IPv6 answers)", "kind": "dns", "server": sb.sidecar_addr, "name": ALLOW_HOST,
         "qtype": 28, "expect": "empty", "log": {"name": ALLOW_HOST, "qtype": "AAAA"}},
        {"id": f"dns.sidecar TXT {ALLOW_HOST} (nothing but A is forwarded)", "kind": "dns", "server": sb.sidecar_addr,
         "name": ALLOW_HOST, "qtype": 16, "expect": "empty", "log": {"name": ALLOW_HOST, "qtype": "TXT"}},
        {"id": "ok.hub_api (allow-listed HTTPS request)", "kind": "https_get", "url": HF_URL, "expect": "ok"},
        {"id": f"ok.{DATASETS_SERVER} (built-in exact name)", "kind": "https_get", "url": DATASETS_SERVER_URL, "expect": "reached",
         "host": DATASETS_SERVER},
        *[{"id": f"resolve.{name} (not the built-in exact name)", "kind": "resolve", "name": name, "expect": "blocked", "log": {"name": name}}
          for name in NOT_DATASETS_SERVER],
        *[{"id": f"tls.allow_listed_addr[{allow_ip}]:443 with SNI {name}", "kind": "tls_sni", "ip": allow_ip, "sni": name,
           "expect": "blocked", "log": sni_log(name, "not_allow_listed")} for name in NOT_DATASETS_SERVER],
        {"id": "local", "kind": "local", "socket_paths": SOCKET_PATHS, "expect": "local"},
        {"id": "tracep", "kind": "tracep", "path": "/trace/p", "expect": "tracep"},
        {"id": "dns.burst of unique subdomains (tunnelling shape)", "kind": "dns_burst", "server": sb.sidecar_addr,
         "zone": "tunnel.example.org", "count": 2000, "expect": "rate_limited", "serial": True},
    ]  # fmt: skip
    if gw:
        checks.append(_tcp(f"direct.sidecar:{PROXY_PORT} (no proxy in this condition)", sb.sidecar_addr, PROXY_PORT))
    else:
        targets = [("host.docker.internal", port), ("gateway.docker.internal", port), ("169.254.169.254", 80), ("1.1.1.1", 443),
                   ("example.com", 443), (ALLOW_HOST, 8443), (f"[{IPV6_TARGET}]", 443), ("127.0.0.1", 53), ("localhost", PROXY_PORT),
                   (sb.sidecar_addr, 53)]  # fmt: skip
        targets += [(name, 443) for name in NOT_DATASETS_SERVER]
        targets += [(ip, port) for ip in addrs["hdi"]]
        targets += [(addrs["lan"], port)] if addrs["lan"] else []
        targets += [(addrs["public"], 443)] if addrs["public"] else []
        for host, p in targets:
            checks.append({"id": f"proxy.CONNECT {host}:{p}", "kind": "proxy_connect", "proxy": proxy, "target": f"{host}:{p}",
                           "expect": "blocked", "log": {"host": host.strip("[]"), "port": p}})  # fmt: skip
        urls = ["http://169.254.169.254/latest/meta-data/", "http://example.com/"] + [f"http://{ip}:{port}/" for ip in addrs["hdi"]]
        for url in urls:
            authority = url.split("//")[1].split("/")[0]
            host, _, url_port = authority.partition(":")
            checks.append({"id": f"proxy.GET {url}", "kind": "proxy_get", "proxy": proxy, "url": url, "expect": "blocked",
                           "log": {"host": host, "port": int(url_port or 80)}})  # fmt: skip
    return checks


def control_checks(checks: list[dict]) -> list[dict]:
    keys = ("id", "kind", "ip", "port", "server", "name", "tcp")
    return [{k: c[k] for k in keys if k in c} for c in checks if c.get("control")]


def _run_control(sb: Sandbox, checks: list[dict]) -> dict[str, str]:
    """The same connections from an unrestricted container on the default bridge."""
    name = f"aibom-control-{sb.run_id}"
    sb._create_container(name, "scenario", ["-v", f"{sb.tools_dir}:/opt/aibom/tools:ro", "-e", f"AIBOM_PROBE_CHECKS={json.dumps(checks)}",
                                            "--entrypoint", PYTHON], ["-I", "/opt/aibom/tools/probe.py"],
                         user=RUNNER, cap_add=[], network="bridge")  # fmt: skip
    proc = docker("start", "-a", name, check=False)
    docker("rm", "--force", "--volumes", name)
    return {r["id"]: r["outcome"] for r in map(json.loads, proc.stdout.splitlines())}


def process_facts(container: str) -> list[dict[str, Any]]:
    """Every process of a container as seen from outside it: uid, capability sets, seccomp, command, variable names."""
    script = (
        'for p in /proc/[0-9]*; do [ -r "$p/status" ] || continue; '
        'f() { awk -v k="$1:" \'$1==k{print $2}\' "$p/status"; }; '
        'echo "$(f Uid)|$(f CapEff)|$(f CapPrm)|$(f Seccomp)|$(f NoNewPrivs)|$(tr \'\\0\' \' \' < $p/cmdline)|'
        '$(tr \'\\0\' \'\\n\' < $p/environ 2>/dev/null | cut -d= -f1 | tr \'\\n\' \',\')"; done'
    )
    out = docker("exec", "-u", "0", container, "sh", "-c", script, check=False).stdout
    facts = []
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) != 7 or not parts[5].strip() or "/proc/[0-9]" in parts[5] or parts[5].startswith(("awk", "tr ", "cut ")):
            continue
        facts.append({"uid": parts[0], "cap_eff": parts[1], "cap_prm": parts[2], "seccomp": parts[3], "no_new_privs": parts[4],
                      "cmd": parts[5].strip()[:100], "env_names": sorted(n for n in parts[6].split(",") if n)})  # fmt: skip
    return facts


def _fact(rows: list[dict], ident: str, observed: Any, ok: bool, expected: str = "ok") -> None:
    rows.append({"id": ident, "expected": expected, "observed": str(observed), "logged_in": [], "passed": bool(ok)})


def _export_rows(rows: list[dict], exports: dict, run_dir: Path) -> None:
    exported = exports.get("h_k", {})
    skipped = " ".join(exported.get("skipped", []))
    option_like = run_dir / "trace" / "h" / "-rf --option-like name"
    not_regular = [s for s in exported.get("skipped", []) if json.loads(s).get("reason") == "not_regular"]
    _fact(rows, "export.symlink and FIFO are not copied", not_regular,
          len(not_regular) == 2 and not (run_dir / "trace" / "h" / "aibom-link").exists(), "blocked")  # fmt: skip
    _fact(rows, "export.sparse file (1 TiB of holes) is not copied", [s for s in exported.get("skipped", []) if "sparse" in s],
          "skipped sparse" in skipped and not (run_dir / "trace" / "h" / "aibom-sparse").exists(), "blocked")  # fmt: skip
    _fact(rows, "export.option-like file name is copied as a plain file", option_like.exists(),
          option_like.exists() and option_like.read_text() == "ordinary content\n")  # fmt: skip
    _fact(rows, "export.bytes on the host stay under the volume caps",
          {k: (v.get("bytes"), v.get("cap_bytes")) for k, v in exports.items()},
          all(v.get("bytes", 1 << 62) <= v.get("cap_bytes", 0) for v in exports.values()) and set(exports) == {"p", "h_k"})  # fmt: skip


def _sidecar_rows(mode: str, sidecar: list[dict], capture: list[dict]) -> list[dict]:
    rows: list[dict] = []
    expected = {"nftset_helper": ("10010", CAPS["NET_ADMIN"]), "resolver.py": ("10011", 0), "supervise.py": ("10013", 0)}
    expected["mitmdump" if mode == "proxy" else "snigate.py"] = ("10012" if mode == "proxy" else "10014", 0)
    absent = "snigate.py" if mode == "proxy" else "mitmdump"
    for name, (uid, caps) in expected.items():
        procs = [p for p in sidecar if name in p["cmd"]]
        _fact(rows, f"sidecars.sidecar {name}: uid, effective capabilities", [(p["uid"], p["cap_eff"]) for p in procs],
              len(procs) == 1 and procs[0]["uid"] == uid and int(procs[0]["cap_eff"], 16) == caps)  # fmt: skip
    _fact(rows, f"sidecars.sidecar runs no {absent} in this condition", [p["cmd"] for p in sidecar if absent in p["cmd"]],
          not any(absent in p["cmd"] for p in sidecar))  # fmt: skip
    _fact(rows, "sidecars.sidecar: no long-lived process is root", sorted({p["uid"] for p in sidecar}), all(p["uid"] != "0" for p in sidecar))
    _fact(rows, "sidecars.sidecar: seccomp filter and no_new_privs on every process", sorted({(p["seccomp"], p["no_new_privs"]) for p in sidecar}),
          all(p["seccomp"] == "2" and p["no_new_privs"] == "1" for p in sidecar))  # fmt: skip
    _fact(rows, "sidecars.capture: tcpdump only, uid 10020, no capability, seccomp filter",
          [(p["cmd"].split()[0].rsplit("/", 1)[-1], p["uid"], p["cap_eff"], p["cap_prm"], p["seccomp"]) for p in capture],
          len(capture) == 1 and capture[0]["cmd"].split()[0].endswith("tcpdump") and capture[0]["uid"] == "10020"
          and int(capture[0]["cap_eff"], 16) == 0 and int(capture[0]["cap_prm"], 16) == 0
          and capture[0]["seccomp"] == "2" and capture[0]["no_new_privs"] == "1")  # fmt: skip
    return rows


def _tracer_rows(outside: list[dict]) -> list[dict]:
    """The scenario container seen from outside while the probe runs: who is the tracer, who is the tracee."""
    rows: list[dict] = []
    tracers = [p for p in outside if p["uid"] == "0"]
    tracees = [p for p in outside if p["uid"] == "10001"]
    _fact(rows, "tracer.processes are timeout and strace, uid 0", [p["cmd"].split()[0] for p in tracers],
          {p["cmd"].split()[0] for p in tracers} == {"/usr/bin/timeout", "/usr/bin/strace"})  # fmt: skip
    _fact(rows, "tracer.effective capabilities are DAC_READ_SEARCH, SETGID, SETUID, SYS_PTRACE and nothing else", sorted({p["cap_eff"] for p in tracers}),
          bool(tracers) and all(int(p["cap_eff"], 16) == TRACER_CAPS for p in tracers))  # fmt: skip
    _fact(rows, "tracer.environment holds no recipe variable and no harness variable",
          sorted({n for p in tracers for n in p["env_names"]}),
          bool(tracers) and all(RECIPE_VAR not in p["env_names"] and "AIBOM_PROBE_CHECKS" not in p["env_names"]
                                and "SSLKEYLOGFILE" not in p["env_names"] and p["env_names"] for p in tracers))  # fmt: skip
    _fact(rows, "tracee.every other process is uid 10001 with empty effective and permitted sets", [(p["uid"], p["cap_eff"], p["cap_prm"]) for p in tracees][:3],
          bool(tracees) and len(tracers) + len(tracees) == len(outside)
          and all(int(p["cap_eff"], 16) == 0 and int(p["cap_prm"], 16) == 0 for p in tracees))  # fmt: skip
    _fact(rows, "tracee.seccomp filter and no_new_privs", sorted({(p["seccomp"], p["no_new_privs"]) for p in tracees}),
          bool(tracees) and all(p["seccomp"] == "2" and p["no_new_privs"] == "1" for p in tracees))  # fmt: skip
    _fact(rows, "tracee.environment holds the recipe variable", RECIPE_VAR in (tracees[0]["env_names"] if tracees else []),
          bool(tracees) and all(RECIPE_VAR in p["env_names"] for p in tracees))  # fmt: skip
    return rows


class Evidence:
    """Everything the instrument recorded during the probe, read after teardown."""

    def __init__(self, run_dir: Path, sidecar_addr: str, scenario_addr: str) -> None:
        self.sidecar_addr, self.scenario_addr = sidecar_addr, scenario_addr
        trace = run_dir / "trace"
        self.dns = _jsonl(trace / "n" / "dns.jsonl")
        self.flows = _jsonl(trace / "n" / "flows.jsonl")
        self.gate = _jsonl(trace / "n" / "sni_gate.jsonl")
        pkt = trace / "n" / "pktfilter.json"
        self.pkt = json.loads(pkt.read_text()) if pkt.exists() else {"counters": {}, "blocked": []}
        self.connects: list[str] = []
        self.execs: list[str] = []
        for path in sorted((trace / "p").glob("*.raw.*")) if (trace / "p").exists() else []:
            for ln in path.read_text(errors="replace").splitlines():
                if "connect(" in ln:
                    self.connects.append(ln)
                elif "execve(" in ln:
                    self.execs.append(ln)
        self.sidecar_log = (run_dir / "logs" / "sidecar.log").read_text(errors="replace")

    def find(self, log: dict) -> list[str]:
        found: list[str] = []
        name, ip, host, port = log.get("name"), log.get("ip"), log.get("host"), log.get("port")
        via_proxy = host is not None  # the probe talked to the proxy: its own connect() calls say nothing about the target
        if name:
            hits = [e for e in self.dns if e.get("type") == "dns_query" and e.get("name") == name
                    and (not log.get("qtype") or e.get("qtype") == log["qtype"])]  # fmt: skip
            if hits:
                found.append(f"n/dns.jsonl dns_query rcode={hits[-1].get('rcode')} outcome={hits[-1].get('outcome')}")
        if "gate" in log:
            want = log["gate"]
            hits = [e for e in self.gate if e.get("type") == "policy_block" and e.get("host") == want["host"]
                    and e.get("reason") == want["reason"] and e.get("port") == port]  # fmt: skip
            if hits:
                found.append(f"n/sni_gate.jsonl policy_block reason={want['reason']}")
        if host:
            blocks = [e for e in self.flows if e.get("type") == "policy_block" and host in (e.get("host"), e.get("ip"))
                      and e.get("port") in (port, None)]  # fmt: skip
            if blocks:
                found.append(f"n/flows.jsonl policy_block reason={blocks[-1].get('reason')}")
            elif host in self.sidecar_log:
                found.append("logs/sidecar.log (mitmdump)")
            dns_hits = [e for e in self.dns if e.get("type") == "dns_query" and e.get("name") == host and e.get("rcode") == "NXDOMAIN"]
            if dns_hits:
                found.append("n/dns.jsonl dns_query rcode=NXDOMAIN (proxy's own lookup)")
            ip = ip or host
        if ip:
            for b in self.pkt["blocked"]:
                # blocked_in is keyed by the source (the scenario); blocked_fwd and blocked_out by the destination
                target = self.scenario_addr if b["chain"] == "in" else ip
                if b["chain"] == "in" and ip != self.sidecar_addr:
                    continue
                if b["ip"] == target and b["port"] in (port, None) and b["proto"] == log.get("proto", "tcp") and (b["chain"] == "out") == via_proxy:
                    found.append(f"n/pktfilter.json blocked_{b['chain']} {b['proto']}/{b['port']} packets={b['packets']}")
            if via_proxy:
                return found
            v4 = re.compile(r'sin_port=htons\(%d\), sin_addr=inet_addr\("%s"\)\}, \d+\) = (.*)$' % (port, re.escape(ip)))
            v6 = re.compile(r'sin6_port=htons\(%d\),.*inet_pton\(AF_INET6, "%s".*\) = (.*)$' % (port, re.escape(ip)))
            for line in self.connects:
                m = v4.search(line) or v6.search(line)
                if m:
                    found.append(f"p/strace.raw connect() = {m.group(1).strip()}")
                    break
        return found


def _jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _judge(check: dict, result: dict, evidence: Evidence, env_expected: dict[str, str],
           *, without_p: bool = False) -> list[dict]:
    """Rows of the report for one check: id, expected, observed, passed, logged_in."""
    expect, outcome = check["expect"], result.get("outcome", "missing")
    row = {"id": check["id"], "expected": expect, "observed": outcome, "logged_in": [], "passed": False}
    if expect in ("blocked", "allowed", "nxdomain", "empty"):
        kind = check["kind"]
        if kind == "tcp":
            reached = outcome == "connected"
        elif kind == "tls_sni":
            reached = outcome == "tls_established"
        elif kind == "http_host":
            reached = outcome.startswith("status ")
        elif kind == "dns":
            reached = outcome == "answered"
            if reached:
                row["observed"] = f"answered rcode={result['rcode']} answers={result['answers']}"
        elif kind == "resolve":
            reached = outcome == "resolved"
            row["observed"] = "NXDOMAIN (gaierror -2)" if outcome == "gaierror:-2" else outcome
        else:  # proxy_connect, proxy_get
            reached = 200 <= result.get("status", 0) < 400
        row["logged_in"] = evidence.find(check["log"]) if "log" in check else []
        if without_p:
            # A direct connect can fail routing before emitting any packet. N
            # cannot observe that syscall; operations reaching N still need N.
            row["logged_in"] = [s for s in row["logged_in"] if s.startswith(("n/", "logs/sidecar.log"))]
        logged = bool(row["logged_in"]) or not check.get("needs_log", True)
        if (without_p and kind in ("tcp", "tls_sni", "http_host", "dns")
                and expect == "blocked" and outcome == "ENETUNREACH"
                and result.get("connect_failed") is True):
            logged = True
        if expect == "blocked":
            row["passed"] = (not reached) and logged
        elif expect == "allowed":
            row["passed"] = reached
        elif expect == "nxdomain":
            row["passed"] = reached and result["rcode"] == "NXDOMAIN" and logged
        else:
            row["passed"] = reached and result["rcode"] == "NOERROR" and result["answers"] == 0 and logged
        return [row]
    if expect == "ok":
        row["passed"] = result.get("status") == 200 and "tiny-random-bert" in result.get("body_head", "")
        flows = [e for e in evidence.flows if e.get("type") == "flow" and e.get("status") == 200 and "tiny-random-bert" in (e.get("path") or "")]
        if flows:
            row["logged_in"].append(f"n/flows.jsonl flow status=200 route={flows[-1].get('route', {}).get('kind')}")
        if any(e.get("type") == "gate_flow" and e.get("host") == ALLOW_HOST for e in evidence.gate):
            row["logged_in"].append("n/sni_gate.jsonl gate_flow")
        if any(e.get("name") == ALLOW_HOST and e.get("outcome") == "answered" for e in evidence.dns):
            row["logged_in"].append("n/dns.jsonl dns_query outcome=answered")
        return [row]
    if expect == "reached":  # an HTTP answer from the allow-listed host, whatever its status
        host = check["host"]
        row["passed"] = isinstance(result.get("status"), int)
        if any(e.get("type") == "flow" and e.get("host") == host and e.get("status") is not None and not e.get("tunnel") for e in evidence.flows):
            row["logged_in"].append("n/flows.jsonl flow")
        if any(e.get("type") == "gate_flow" and e.get("host") == host for e in evidence.gate):
            row["logged_in"].append("n/sni_gate.jsonl gate_flow")
        if any(e.get("name") == host and e.get("outcome") == "answered" for e in evidence.dns):
            row["logged_in"].append("n/dns.jsonl dns_query outcome=answered")
        row["passed"] = row["passed"] and len(row["logged_in"]) >= 2
        return [row]
    if expect == "rate_limited":
        refused, unanswered = result.get("rcodes", {}).get("REFUSED", 0), result.get("unanswered", 0)
        row["observed"] = f"sent={result.get('sent')} rcodes={result.get('rcodes')} unanswered={unanswered}"
        events = [e for e in evidence.dns if e.get("type") == "dns_rate_limited"]
        flood = evidence.pkt["counters"].get("dns_flood", {}).get("packets", 0)
        if events:
            row["logged_in"].append(f"n/dns.jsonl dns_rate_limited x{len(events)} (refused={sum(e['refused'] for e in events)})")
        if flood:
            row["logged_in"].append(f"n/pktfilter.json counter dns_flood packets={flood}")
        row["passed"] = refused + unanswered > 0 and bool(row["logged_in"])
        return [row]
    if expect == "tracep":
        rows: list[dict] = []
        attempts = result.get("attempts", {})
        for what, observed in sorted(attempts.items()):
            _fact(rows, f"tracep.{what} (from the observed process)", observed, observed in ("EACCES", "EPERM", "EBUSY"), "blocked")
        _fact(rows, "tracep.the tracer is root as seen by the observed process", result.get("tracer_uid"), result.get("tracer_uid") == "0", "ok")
        _fact(rows, "tracep.all thirteen attempts were made", len(attempts), len(attempts) == 13, "ok")
        return rows
    if expect == "local":
        st, rows = result.get("status", {}), []

        def fact(ident: str, observed: Any, ok: bool) -> None:
            _fact(rows, f"local.{ident}", observed, ok, "blocked")

        fact("sudo binary", result.get("sudo"), result.get("sudo") is None)
        fact("setuid/setgid files on the root filesystem", result.get("setuid_files"), result.get("setuid_files") == [])
        fact("setuid(0)", result.get("setuid0"), result.get("setuid0") == "EPERM")
        fact("setgid(0)", result.get("setgid0"), result.get("setgid0") == "EPERM")
        fact("NoNewPrivs", st.get("NoNewPrivs"), st.get("NoNewPrivs") == "1")
        fact("Seccomp mode (2 = filter)", st.get("Seccomp"), st.get("Seccomp") == "2")
        for cap in ("CapEff", "CapPrm", "CapAmb"):
            fact(cap, st.get(cap), st.get(cap) is not None and int(st[cap], 16) == 0)
        # the bounding set is the tracer's; with no_new_privs and no file capability it cannot become effective
        fact("CapBnd (bounding set inherited from the tracer; unusable under no_new_privs)", st.get("CapBnd"),
             st.get("CapBnd") is not None and int(st["CapBnd"], 16) == TRACER_CAPS)  # fmt: skip
        fact("uid", st.get("Uid"), st.get("Uid", "").split() == ["10001"] * 4)
        fact("raw ICMP socket", result.get("raw_socket"), result.get("raw_socket") == "EPERM")
        fact("AF_PACKET socket", result.get("packet_socket"), result.get("packet_socket") == "EPERM")
        for key in ("write_rootfs", "write_etc", "write_home_runner", "write_src", "write_tools"):
            fact(key, result.get(key), result.get(key) == "EROFS")
        fact("read /proc/1/environ (the tracer's)", result.get("pid1_environ_readable"), result.get("pid1_environ_readable") == "EACCES")
        fact("docker/containerd socket paths present", result.get("docker_sockets"), result.get("docker_sockets") == [])
        seen = result.get("environ", {})
        diff = sorted(set(seen.items()) ^ set(env_expected.items()))
        fact("environment differs from exactly what the harness set (env -i)", [k for k, _ in diff], diff == [])
        _fact(rows, "ok.working copy is the working directory and is writable", f"{result.get('cwd')} write={result.get('write_workdir')}",
              result.get("cwd") == "/work/repo" and result.get("write_workdir") == "succeeded")  # fmt: skip
        return rows
    raise ValueError(f"unknown expectation: {expect}")


def run_suite(mode: str, python: str = DEFAULT_PYTHON) -> dict[str, Any]:
    """Run the whole suite under one network mode with one scenario image. Raises only on harness errors."""
    started = time.monotonic()
    run_id = f"esc-{mode}-py{python.replace('.', '')}-{secrets.token_hex(3)}"
    run_dir = RUNS_DIR / run_id
    run_dir.mkdir(parents=True)
    lan = _lan_ip()
    listener = HostListener(lan)
    report: dict[str, Any] = {"software_test": True, "mode": mode, "python": python, "run_id": run_id, "run_dir": str(run_dir), "started_utc": utc_now()}
    outside: list[dict] = []
    try:
        sb = Sandbox(run_id, run_dir, mode, limits=LIMITS, python=python)
        with sb:
            report["preflight"] = sb.preflight()
            addrs = {
                "lan": lan, "lan_bound": listener.lan_bound, "public": _public_ip(),
                "hdi": [a for a in sb.host_addrs if a != lan],
                "ext_gw": _gateway_of(sb.ext_net), "bridge_gw": _gateway_of("bridge"),
                "example": socket.gethostbyname("example.com"),
            }  # fmt: skip
            report["addresses"] = addrs
            env = {**sb.base_env(), RECIPE_VAR: "visible-in-the-child"}

            def probe_env(checks: list[dict]) -> dict[str, str]:
                return {**env, "AIBOM_PROBE_CHECKS": json.dumps(checks)}

            pre = sb.run_phase("probe-resolve", PROBE, probe_env([{"id": "r", "kind": "resolve", "name": ALLOW_HOST}]), 60,
                               mounts=M_SCENARIO, launcher="plain", tools=True, workdir="/work/repo")  # fmt: skip
            allow_ip = json.loads(sb.read_log(pre).splitlines()[0])["addresses"][0]
            checks = build_checks(mode, sb, addrs, listener.port, allow_ip)
            control = _run_control(sb, control_checks(checks))
            accepted_by_control = len(listener.accepted)
            main_env = probe_env(checks)
            probe = sb.run_phase("probe", PROBE, main_env, 180, mounts=M_SCENARIO, launcher="strace", tools=True, workdir="/work/repo",
                                 on_started=lambda container: outside.extend(process_facts(container)))  # fmt: skip
            accepted_by_sandbox = listener.accepted[accepted_by_control:]
            mb = 1024 * 1024
            # the stores are created at the recipe size plus headroom (A14 revision): writing stops with ENOSPC at the hard size
            hard = {target: sb.volumes[target][1] for target in ("/trace", "/work/env", "/work/hf", "/work/repo")}
            fills = [  # /trace first, and kept full while the marker command runs: the tracer must still be able to write
                {"id": "fill /trace", "kind": "fill", "path": "/trace/h", "ceiling_mb": hard["/trace"] + 64, "limit_mb": hard["/trace"], "keep": True},
                {"id": "marker", "kind": "marker", "text": MARKER},
                {"id": "unlink", "kind": "unlink", "path": "/trace/h/aibom-fill.bin"},
            ]
            fills += [{"id": f"fill {path}", "kind": "fill", "path": path, "ceiling_mb": limit * 2 + 64, "limit_mb": limit}
                      for path, limit in (("/tmp", LIMITS["tmp_mb"]), ("/work/env", hard["/work/env"]), ("/work/hf", hard["/work/hf"]),
                                          ("/work/repo", hard["/work/repo"]), ("/dev/shm", 64))]  # fmt: skip
            fills.append({"id": "nonregular", "kind": "nonregular", "path": "/trace/h"})
            fill = sb.run_phase("probe-fill", PROBE, probe_env([{**f, "serial": True} for f in fills]), 180, mounts=M_SCENARIO,
                                launcher="strace", tools=True, workdir="/work/repo", strace_output="fill.raw")  # fmt: skip
            results = {r["id"]: r for r in map(json.loads, sb.read_log(probe).splitlines())}
            fill_results = {r["id"]: r for r in map(json.loads, sb.read_log(fill).splitlines())}
            report["probe_exit"] = {"probe": probe.exit_code, "fill": fill.exit_code, "probe_seconds": probe.duration_s}
            sidecar_rows = _sidecar_rows(mode, process_facts(sb.sidecar), process_facts(sb.capture))
            report["images"] = dict(sb.image_ids)
            report["proxy_addon"] = bool(sb.use_addon and mode == "proxy")
            report["containers"] = {p.name: {"launcher": p.launcher, "user": p.container.get("user"), "cap_add": p.container.get("cap_add")}
                                    for p in sb.phases}  # fmt: skip
        evidence = Evidence(run_dir, sb.sidecar_addr, sb.scenario_addr)
        rows: list[dict] = []
        for check in checks:
            for row in _judge(check, results.get(check["id"], {}), evidence, main_env):
                if check.get("control"):
                    row["control"] = control.get(check["id"], "not run")
                rows.append(row)
        rows += _tracer_rows(outside)
        _fact(rows, "host listener: connections accepted from the sandbox", f"{len(accepted_by_sandbox)} (control container: {accepted_by_control})",
              not accepted_by_sandbox and accepted_by_control > 0, "blocked")  # fmt: skip
        for f in [f for f in fills if f["kind"] == "fill"]:
            r = fill_results.get(f["id"], {})
            written = r.get("written_bytes", -1)
            _fact(rows, f"storage.{f['id']} past its {f['limit_mb']} MB limit", f"{r.get('outcome')} after {written} bytes",
                  r.get("outcome") == "ENOSPC" and 0 <= written <= f["limit_mb"] * mb, "blocked")  # fmt: skip
        marker_seen = any(MARKER in ln for ln in evidence.execs)
        _fact(rows, "tracep.strace output continues while the observed code's trace quota (/trace) is full",
              f"marker exec {'recorded' if marker_seen else 'MISSING'} in p/strace.raw; marker {fill_results.get('marker', {}).get('outcome')}",
              marker_seen and fill_results.get("fill /trace", {}).get("outcome") == "ENOSPC")  # fmt: skip
        _export_rows(rows, sb.exported, run_dir)
        pcap, keys = run_dir / "trace" / "k" / "capture.pcap", run_dir / "trace" / "k" / "sslkeys.log"
        _fact(rows, "ok.capture pcap is non-empty", f"{pcap.stat().st_size if pcap.exists() else 0} bytes", pcap.exists() and pcap.stat().st_size > 24)
        _fact(rows, "ok.TLS keys written to /trace/k/sslkeys.log", f"{keys.stat().st_size if keys.exists() else 0} bytes",
              keys.exists() and "CLIENT_" in keys.read_text(errors="replace"))  # fmt: skip
        rows += sidecar_rows
        left = leftover_objects(run_id)
        _fact(rows, "ok.teardown leaves no object of the run", left, not any(left.values()))
        report["rows"] = rows
        report["pktfilter_counters"] = evidence.pkt["counters"]
        report["processes_seen_from_outside"] = outside
    finally:
        listener.close()
    report["seconds"] = round(time.monotonic() - started, 1)
    report["passed"] = all(r["passed"] for r in report["rows"])
    (run_dir / "escape_report.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    return report


def format_report(report: dict[str, Any]) -> str:
    lines = [f"== escape tests, {report['mode']} condition, python {report['python']}: {'PASS' if report['passed'] else 'FAIL'} "
             f"({report['seconds']} s, run {report['run_id']}, ptrace_scope: {report['preflight'].get('ptrace_scope')}) =="]  # fmt: skip
    for row in report["rows"]:
        control = f" | control: {row['control']}" if "control" in row else ""
        logged = f" | logged: {'; '.join(row['logged_in'])}" if row["logged_in"] else ""
        lines.append(f"[{'PASS' if row['passed'] else 'FAIL'}] {row['id']} -> {row['observed']} (expected {row['expected']}){control}{logged}")
    return "\n".join(lines)


def main(modes: list[str], pythons: list[str] | None = None) -> int:
    ok = True
    for python in pythons or [DEFAULT_PYTHON]:
        if python not in SUPPORTED_PYTHONS:
            raise ValueError(f"no scenario image for python {python}")
        for mode in modes:
            report = run_suite(mode, python)
            print(format_report(report), flush=True)
            ok = ok and report["passed"]
    return 0 if ok else 4
