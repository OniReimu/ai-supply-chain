"""Sandbox harness of EXP-2026-003: runs one recipe under one condition.

    python -m aibom_v2.sandbox.harness build-images [--python 3.11]
    python -m aibom_v2.sandbox.harness run --recipe R --condition C --out data/v2/sandbox_runs/<run_id>/
        (study runs; software tests of the harness go to data/v2/sandbox_selftest/<run_id>/ and are marked as such)
    python -m aibom_v2.sandbox.harness tool-run --recipe T --out data/v2/tool_runs/<run_id>/
    python -m aibom_v2.sandbox.harness escape-tests [--mode proxy|gateway|both]
    python -m aibom_v2.sandbox.harness clean [--run <run_id>]

Topology, restrictions, the trust model of the observation layers and the
reasons for each choice are in README.md next to this file. The harness runs
nothing from a repository on the host (not even ``git``) and passes no host
environment variable to any container.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import ipaddress
import json
import math
import mmap
import os
import platform as host_platform
import random
import re
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator

from . import images
from .dockerutil import LABEL_PID, LABEL_RUN, DockerError, client_env, docker, require_prefixed, utc_now
from .recipe import CONDITIONS, DEFAULT_LIMITS, Recipe, RecipeError, SystemPackage, load as load_recipe

HARNESS_VERSION = "2"
PACKAGE_DIR = Path(__file__).resolve().parent
SRC_DIR = PACKAGE_DIR.parents[1]  # .../src
TRACE_SRC_DIR = SRC_DIR / "aibom_v2" / "trace"
ADDON_PATH = TRACE_SRC_DIR / "proxy" / "addon.py"
BOOTSTRAP_DIR = TRACE_SRC_DIR / "bootstrap"
TOOLS_DIR = PACKAGE_DIR / "payloads"

RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
RUNS_PARENT = ("data", "v2", "sandbox_runs")  # study runs: real repositories at frozen commits
TOOL_PARENT = ("data", "v2", "tool_runs")  # study runs of third-party AIBOM generators (EXP-2026-002)
SELFTEST_PARENT = ("data", "v2", "sandbox_selftest")  # software tests of the instrument: hand-built, never results
FATAL_PROXY_REASONS = ("internal_error", "sink_failure")  # SCHEMA.md A5/A6: the proxy went fail-closed; the run is invalid
# The addon announces its fatal state on its logger as "aibom recorder is failing closed (<reason>): <detail>". When the
# reason is sink_failure the flow log is the thing that failed, so this line in the sidecar's container log is the only
# record of it. tests/sandbox/test_validity_unit.py pins the text against the addon's source.
PROXY_FATAL_LOG_MARKER = "aibom recorder is failing closed ("
SIDECAR_LOG_CAP = 8 * 1024 * 1024  # bytes of the sidecar's container log kept in logs/sidecar.log
SUBNET_POOL = ipaddress.ip_network("10.213.0.0/16")
LABEL_NONCE = "aibom.sandbox.nonce"
PROXY_PORT = 8080
RUNNER_UID = 10001
RUNNER = f"{RUNNER_UID}:{RUNNER_UID}"
ROOT = "0:0"
UID_PROXY = "10012"
UID_CAPTURE = "10020"
PYTHON = "/usr/local/bin/python3"
PHASE_LOG_CAP = 8 * 1024 * 1024
POLL_S = 2.0
VM_RESERVE_MB = 1024
SIDECAR_MEMORY_MB = 768
CAPTURE_OVERHEAD_MB = 256  # memory of the capture container beyond its kernel buffer (limits.capture_buffer_kib)
# SCHEMA.md A13 rule 1 and its third addendum: the accounting margin of a phase's memory limit. tmpfs pages are charged
# to the cgroup of the container that writes them, and so is the kernel memory that goes with them. Measured on this
# Docker VM (kernel 6.10, cgroup v2; data/v2/sandbox_selftest/_wpd_logs/a13_margin_measurement.log):
#   data: writing N bytes into one tmpfs file is charged N + 2.6 MB (N = 256 MiB), 4.5 MB (1 GiB), 9.2 MB (3 GiB),
#         21.6 MB (8 GiB): 2.05 MB + N x 0.00227 fits all four; a 3 GiB write is killed at N + 4 MiB, passes at N + 8 MiB.
#   files: every file costs about 950 bytes of slab whatever its size (50,000 files: 47.5 MB, 200,000: 190.8 MB),
#         which the free bytes of a store do not show.
# Margin of a phase = MARGIN_CONSTANT_MB + (free bytes of its writable stores and its /tmp) / MARGIN_DATA_DIVISOR
#                     + (free inodes of those stores and the inode limit of its /tmp) x MARGIN_PER_INODE_BYTES.
# Each coefficient is the measured one rounded up: 1/400 > 0.00227, 1024 B > 954 B, 16 MiB > 2.05 MB.
MARGIN_CONSTANT_MB = 16
MARGIN_DATA_DIVISOR = 400
MARGIN_PER_INODE_BYTES = 1024
MIB = 1024 * 1024
# A13 rule 7: how long the harness waits, after the build container is gone, for the sidecar to hold no TCP
# connection with the scenario's address before it declares the boundary not clean.
BOUNDARY_WAIT_S = 20.0
QUIET_S = 2.0  # quiescence: no socket and no packet over this interval, twice the polling period of a phase
HOLDER_MEMORY_MB = 64  # hard limit of the holder, the idle container that owns the network namespace
HOLDER_PIDS = 32  # 8 was too few once the store sampler ran beside a statvfs exec: "Cannot fork", exec exit 137
HELPER_MEMORY_MB = 256  # hard limit of the harness's one-shot helpers (export, default route); one at a time
OBSERVER_READ_BOUND_S = 0.5  # a read of the sidecar's clock that takes longer is not used (it would widen the window)
OBSERVER_READ_ATTEMPTS = 3
# SCHEMA.md A14: free bytes and inodes of the writable stores are sampled during the build and scenario phases; a store
# whose use exceeds its recipe size (the soft limit, below the hard size by the headroom) censors the run (store_limit).
STORE_SAMPLE_INTERVAL_S = 0.25
# A14 revision: every writable store is created with its recipe size plus headroom; the recipe size is the soft
# limit, and a sample with more used than that censors. A writer meets ENOSPC only after the whole headroom.
STORE_HEADROOM_MIN_BYTES = 128 * 1024 * 1024
STORE_HEADROOM_FRACTION = 0.10
STORE_HEADROOM_MIN_INODES = 2048
STORE_HEADROOM_INODE_FRACTION = 0.05
SAMPLED_PHASES = ("build", "run")
SAMPLER_MAX_GAP_S = 2.0  # A14 addendum: a gap above this between two samples is loss of coverage (instrument failure)
PHASE_TMP = {"build": "/phase-tmp/build", "run": "/phase-tmp/run"}  # /tmp of the sampled phases, as the holder sees it
CAPTURE_FILES = {"legacy": "capture.pcap", "build": "build.pcap", "run": "run.pcap"}
BUILD_CAPTURE_LOSS_STATES = ("reached_cap", "kernel_drop", "capture_unprocessed")  # A13 rule 9: recorded, nothing more
SIDECAR_FILE_CAP = 256 * 1024 * 1024  # per file the sidecar writes on the host (flows.jsonl, dns.jsonl, sni_gate.jsonl)
HOST_RESERVE_BYTES = 5 * 1024**3
MAX_PHASES = 16

# This daemon's default is "seccomp=unconfined", so the profile is passed explicitly on every container: the Moby
# default profile of the daemon's version, vendored here (source URL and sha256 in seccomp/seccomp.lock.json). The
# preflight then checks that the kernel reports filter mode (Seccomp: 2) inside the traced process.
SECCOMP_LOCK = json.loads((PACKAGE_DIR / "seccomp" / "seccomp.lock.json").read_text(encoding="utf-8"))
SECCOMP_PROFILE = PACKAGE_DIR / "seccomp" / SECCOMP_LOCK["file"]
SECCOMP = f"seccomp={SECCOMP_PROFILE}"

# Built-in allow-list. Exact names wherever the name is known; suffixes only for domains whose every name is run by
# the operator of the service (the Hub's payload hosts are regional: <region>.<cloud>.cdn.hf.co, *.xethub.hf.co).
# A recipe can add exact names; it can never add a suffix.
BUILTIN_ALLOW_NAMES = [
    "huggingface.co", "hf.co",                                                  # the Hub
    "datasets-server.huggingface.co",                                           # the Hub's dataset viewer API, called by `datasets`
    "cdn-lfs.hf.co", "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co",                # its LFS payload hosts
    "cdn-lfs.huggingface.co", "cdn-lfs-us-1.huggingface.co", "cdn-lfs-eu-1.huggingface.co",
    "pypi.org", "files.pythonhosted.org",                                       # the Python package index and its files
    "github.com", "codeload.github.com", "raw.githubusercontent.com",           # GitHub: fetch, archives, raw content
]  # fmt: skip
BUILTIN_ALLOW_SUFFIXES = ["cdn.hf.co", "xethub.hf.co"]

# Layer P wrapper (design, "Layer P"; SCHEMA.md A2: with -y). The preflight asks the installed strace which of the
# registered syscall names it accepts on this architecture; the run uses, and run.json records, exactly that list.
STRACE_BASE = ["/usr/bin/strace", "-ff", "-v", "-y", "-s", "65535", "-ttt"]
STRACE_SYSCALLS = ["clone", "clone3", "fork", "vfork", "execve", "execveat", "exit_group", "connect", "open", "openat", "openat2"]
STRACE_REQUIRED = {"clone", "execve", "exit_group", "connect", "openat"}  # without these Layer P is not Layer P

CA_VARS = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "NODE_EXTRA_CA_CERTS")
PROXY_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY")
# Loopback stays inside the container: a program that talks to its own local server (Gradio's self-check, a local
# model server) must not be sent to the proxy, which refuses 127.0.0.1. Nothing else is exempted from the proxy.
NO_PROXY_VARS = ("NO_PROXY", "no_proxy")
NO_PROXY_VALUE = "localhost,127.0.0.1,::1"
CA_BUNDLE_IN_CONTAINER = "/etc/ssl/certs/ca-certificates.crt"

# How a phase's process is started. The untrusted process tree always runs as runner (10001) with empty effective and
# permitted capability sets, no_new_privs and the seccomp filter; what differs is who starts it.
#   None      the container itself runs as runner, --cap-drop ALL (trusted helper scripts, the fetch)
#   "plain"   root PID 1 (`timeout`) with SETUID+SETGID, which drops to runner through setpriv and `env -i`
#   "strace"  root PID 1 (`timeout`) starts strace as root; strace -u runner starts the command. SETUID+SETGID for
#             -u; SYS_PTRACE to trace a process of another uid; DAC_READ_SEARCH because strace -y resolves descriptors
#             through /proc/<pid>/fd, a directory only its owner may search (without it only AT_FDCWD is annotated)
#   "root"    root PID 1 (`timeout`) runs a trusted script as root with the same four (the preflight)
#   "reader"  root with no capability at all (reads the tracer's volume at export)
LAUNCHER_CAPS: dict[str | None, list[str]] = {
    None: [],
    "plain": ["SETGID", "SETUID"],
    "strace": ["DAC_READ_SEARCH", "SETGID", "SETUID", "SYS_PTRACE"],
    "root": ["DAC_READ_SEARCH", "SETGID", "SETUID", "SYS_PTRACE"],
    "reader": [],
}

M_SCENARIO = {"/work/env": False, "/work/hf": False, "/src": True, "/work/repo": False, "/trace": False, "/trace/p": False}


class HarnessError(RuntimeError):
    """The run cannot proceed; nothing about the repository is concluded from it."""


class Refused(HarnessError):
    """The recipe or the fetched tree does not satisfy a rule; nothing of the repository was run."""


class InstrumentFailure(HarnessError):
    """A component of the instrument failed (preflight, sidecar, capture, tracer)."""


class TeardownError(HarnessError):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("teardown incomplete: " + " | ".join(errors))
        self.errors = errors


@dataclass
class PhaseResult:
    name: str
    exit_code: int | None
    killed: str | None  # None | wall_clock | download_budget | capture_limit | store_limit | store_sampler_failed | capture_stopped | sidecar_stopped | oom
    killed_utc: str | None
    started_utc: str
    ended_utc: str
    duration_s: float
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    launcher: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    argv: list[str] = field(default_factory=list)
    container: dict[str, Any] = field(default_factory=dict)  # snapshot taken at creation: image id, user, capabilities
    removed: bool = True  # the container was confirmed gone after the phase (A13 rule 7)
    # The same two instants as started_utc and ended_utc, read on the sidecar's clock (the Docker VM's, which also
    # stamps Layer N, DNS, the SNI gate and the packets): taken just before the container is started and just after
    # it has exited, so the window is never narrower than the phase. Both null if either read failed.
    observer_started_utc: str | None = None
    observer_ended_utc: str | None = None
    observer_reads: dict[str, Any] = field(default_factory=dict)  # every attempt of both reads, with its latency
    stores_after: dict[str, Any] = field(default_factory=dict)  # free bytes and inodes of the writable stores at the end
    stores_exhausted: list[dict[str, str]] = field(default_factory=list)  # [{store, what: "bytes" | "inodes"}]
    stores_min_free: dict[str, Any] = field(default_factory=dict)  # A14: what the sampler saw during the phase
    store_limit: dict[str, Any] | None = None  # A14: the first sample over a soft limit: store, what, utc, use
    memory_limit_bytes: int | None = None  # the container's memory limit (A13 rule 1 or 3)
    memory_limit_components: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and self.killed is None


# --------------------------------------------------------------------------- host-side helpers


@contextlib.contextmanager
def interrupts_deferred() -> Iterator[None]:
    """SIGINT and SIGTERM stay pending while the block runs and are delivered when it ends."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def is_software_test(run_dir: str | Path) -> bool:
    """Is this path under the self-test parent? (A path under a study parent gives False; any other path is refused.)

    It classifies a path and nothing more: whether a run is a study run is decided by its admission through a
    registry (``study`` block), see :func:`admit_study` and :func:`assert_study_run`.
    """
    path = Path(run_dir).resolve()
    if not RUN_ID_RE.match(path.name) or path.parts[-4:-1] not in (RUNS_PARENT, TOOL_PARENT, SELFTEST_PARENT):
        raise HarnessError(
            f"a run directory is {'/'.join(RUNS_PARENT)}/<run_id> or {'/'.join(TOOL_PARENT)}/<run_id> (study) or "
            f"{'/'.join(SELFTEST_PARENT)}/<run_id> (software test), with run_id matching {RUN_ID_RE.pattern}: {path}"
        )
    return path.parts[-4:-1] == SELFTEST_PARENT


def run_dir_for(out: str | Path, kind: str = "scenario_run", study: bool = False) -> Path:
    """Resolve ``--out``: a new or empty directory in the place this run may be written to.

    A study run (admitted through a registry, ``--study``) goes under the study parent of its kind: scenario runs
    under sandbox_runs, tool runs under tool_runs. Every other run is a software test and goes under
    sandbox_selftest; it is refused under either study parent.
    """
    path = Path(out).resolve()
    is_software_test(path)  # one of the three parents, and a well-formed run id
    parent = path.parts[-4:-1]
    wanted = {"scenario_run": RUNS_PARENT, "tool_run": TOOL_PARENT}[kind]
    if study and parent != wanted:
        raise HarnessError(f"a study {kind} is written under {'/'.join(wanted)}/<run_id>, not {path}")
    if not study and parent != SELFTEST_PARENT:
        raise HarnessError(f"without --study a run is a software test: it is written under {'/'.join(SELFTEST_PARENT)}/<run_id>, "
                           f"never under {'/'.join(RUNS_PARENT)} or {'/'.join(TOOL_PARENT)}: {path}")  # fmt: skip
    if path.exists() and any(path.iterdir()):
        raise HarnessError(f"run directory already exists and is not empty: {path}")
    return path


# ---- study admission: a registry of recipe hashes per experiment, not the output path

SCENARIO_KINDS = ("calibration", "diagnostic", "pilot")
TOOL_KINDS = ("tool",)
LEGACY_REGISTRY = ("experiments", "EXP-2026-003", "study_recipes.json")  # scenario runs made before the study marker
LEGACY_ADMISSION = "recipe_hash_legacy"
# What Python read when this process started: the harness's own modules, by path relative to src/aibom_v2/.
IMPORTED_SANDBOX_SOURCES = {f"sandbox/{p.name}": hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(PACKAGE_DIR.glob("*.py"))}


AIBOM_V2_DIR = SRC_DIR / "aibom_v2"
SOURCE_SKIP_DIRS = ("__pycache__",)
SOURCE_SKIP_SUFFIXES = (".pyc", ".pyo")


def source_files(root: Path) -> dict[str, str]:
    """sha256 of every regular file under ``root``, by path relative to it; caches left out, links refused."""
    found: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in SOURCE_SKIP_DIRS for part in rel.parts) or path.suffix in SOURCE_SKIP_SUFFIXES or path.is_dir():
            continue
        if path.is_symlink() or not path.is_file():
            raise HarnessError(f"the source tree holds something that is not a regular file: {path}")
        found[rel.as_posix()] = sha256_file(path)
    return found


def combined_sha256(files: dict[str, str]) -> str:
    """One digest over a file list: sha256 of the sorted "path<NUL>sha256<LF>" lines."""
    return hashlib.sha256("".join(f"{k}\0{v}\n" for k, v in sorted(files.items())).encode()).hexdigest()


def snapshot_source(dest: Path) -> dict[str, Any]:
    """Copy the whole ``src/aibom_v2/`` tree (sandbox, trace, every package; no caches) to ``dest`` and hash the copy.

    The containers of the run mount this copy, never the live tree, so the digest is the code that ran (A14
    addendum). The harness's own modules were read by Python when it started: they must still be the files that
    are copied, or the run is refused.
    """
    if dest.exists():
        raise HarnessError(f"source snapshot already exists: {dest}")
    shutil.copytree(AIBOM_V2_DIR, dest, ignore=shutil.ignore_patterns(*SOURCE_SKIP_DIRS, *[f"*{s}" for s in SOURCE_SKIP_SUFFIXES]),
                    symlinks=True)  # fmt: skip
    files = source_files(dest)
    changed = [rel for rel, digest in IMPORTED_SANDBOX_SOURCES.items() if files.get(rel) != digest]
    if changed:
        raise HarnessError(f"the harness changed on disk since this process imported it: {changed}")
    if source_files(AIBOM_V2_DIR) != files:
        raise HarnessError("the source tree changed while it was being copied; start the run again")
    return {"files": files, "sha256": combined_sha256(files), "file_count": len(files),
            "bytes": sum(p.stat().st_size for p in dest.rglob("*") if p.is_file()), "taken_utc": utc_now(),
            "snapshot": "sandbox/source/aibom_v2 of the run directory, mounted read-only by every container, removed at teardown"}  # fmt: skip


def recipe_content_sha256(recipe: dict[str, Any]) -> str:
    """Hash of a validated recipe as ``run.json`` records it (``recipe``): canonical JSON, sorted keys, no spaces."""
    return hashlib.sha256(json.dumps(recipe, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def load_registry(path: Path) -> tuple[dict[str, Any], str]:
    """A study registry and the sha256 of the file. ``{"schema": 1, "recipes": [{"sha256", "kind", "path", ...}], ...}``."""
    if not path.is_file():
        raise HarnessError(f"no study registry at {path}")
    data = path.read_bytes()
    try:
        registry = json.loads(data)
    except json.JSONDecodeError as exc:
        raise HarnessError(f"study registry {path} is not JSON: {exc}") from exc
    if not isinstance(registry, dict) or registry.get("schema") != 1 or not isinstance(registry.get("recipes"), list):
        raise HarnessError(f"study registry {path}: expected {{schema: 1, recipes: [...]}}")
    return registry, hashlib.sha256(data).hexdigest()


def _registry_entry(registry: dict[str, Any], key: str, value: str, kinds: tuple[str, ...]) -> dict[str, Any] | None:
    for entry in registry["recipes"]:
        if isinstance(entry, dict) and entry.get(key) == value and entry.get("kind") in kinds:
            return entry
    return None


def admit_study(recipe_file: str | Path, registry_file: str | Path, kinds: tuple[str, ...], run_dir: Path) -> dict[str, Any]:
    """The ``study`` block of a run, or :class:`Refused`: the recipe file's sha256 must be listed in the registry
    with a kind this command runs. The registry is named relative to the project root (three levels above the run)."""
    root = run_dir.resolve().parents[3]
    registry_path = Path(registry_file).resolve()
    try:
        relative = registry_path.relative_to(root)
    except ValueError as exc:
        raise Refused(f"the study registry must lie in the project of the run directory ({root}): {registry_path}") from exc
    registry, registry_sha = load_registry(registry_path)
    recipe_sha = sha256_file(Path(recipe_file))
    entry = _registry_entry(registry, "sha256", recipe_sha, kinds)
    if entry is None:
        raise Refused(f"recipe {recipe_file} (sha256 {recipe_sha}) is not admitted by {relative} as one of {', '.join(kinds)}")
    return {"registry": relative.as_posix(), "registry_sha256": registry_sha, "recipe_sha256": recipe_sha, "kind": entry["kind"]}


def _study_admission(path: Path, record: dict[str, Any], kinds: tuple[str, ...], legacy: bool) -> str:
    """How a run under a study parent is admitted; raises unless it is. Never decided by the path alone."""
    root = path.parents[3]
    study = record.get("study")
    if isinstance(study, dict):
        if record.get("software_test") is not False:
            raise HarnessError(f"software_test is {record.get('software_test')!r}, not false: {path}")
        manifest_path = path / "manifest.json"
        if not manifest_path.is_file():
            raise HarnessError(f"no manifest.json in {path}")
        recorded = (json.loads(manifest_path.read_text(encoding="utf-8")).get("recipe") or {}).get("sha256")
        if not recorded or recorded != study.get("recipe_sha256"):
            raise HarnessError(f"the recipe hash in the manifest ({recorded}) is not the one of the study block: {path}")
        registry, _ = load_registry(root / str(study.get("registry")))
        entry = _registry_entry(registry, "sha256", recorded, kinds)
        if entry is not None and entry["kind"] == study.get("kind"):
            record["admitted_recipe_path"] = entry.get("path")
            return "study_registry"
        # A recipe file revised after the run: the registry keeps the earlier hashes of the entry in "superseded".
        # Runs made with such a version stay study runs; a new run needs the current hash (admit_study).
        for old_entry in registry["recipes"]:
            if (isinstance(old_entry, dict) and old_entry.get("kind") == study.get("kind") and old_entry.get("kind") in kinds
                    and isinstance(old_entry.get("superseded"), list) and recorded in old_entry["superseded"]):  # fmt: skip
                record["admitted_recipe_path"] = old_entry.get("path")
                return "superseded_version"
        raise HarnessError(f"recipe {recorded} is not in the registry {study.get('registry')} as {study.get('kind')!r}: {path}")
    if not legacy:
        raise HarnessError(f"no study block: the run was not admitted through a registry (--study): {path}")
    # Runs made before the study marker existed: their manifests carry no recipe hash, so the recipe as run.json
    # recorded it is hashed and looked up among the registry's content hashes. Closed by a start-time limit.
    registry, _ = load_registry(root.joinpath(*LEGACY_REGISTRY))
    rule = registry.get("legacy") or {}
    if rule.get("admitted_by") != LEGACY_ADMISSION or not isinstance(rule.get("started_before_utc"), str):
        raise HarnessError(f"no study block, and the registry has no legacy rule: {path}")
    if record.get("software_test") is not False:
        raise HarnessError(f"software_test is {record.get('software_test')!r}, not false: {path}")
    started = record.get("started_utc")
    if not isinstance(started, str) or not started < rule["started_before_utc"]:
        raise HarnessError(f"no study block, and the run started at {started}, not before {rule['started_before_utc']}: {path}")
    content = recipe_content_sha256(record["recipe"]) if isinstance(record.get("recipe"), dict) else None
    if content is None or _registry_entry(registry, "content_sha256", content, kinds) is None:
        raise HarnessError(f"no study block, and the recorded recipe (content sha256 {content}) is not in the registry: {path}")
    return LEGACY_ADMISSION


def _read_run(path: Path, parent: tuple[str, ...]) -> dict[str, Any]:
    if path.parts[-4:-1] != parent:
        raise HarnessError(f"not under {'/'.join(parent)}: {path}")
    record_path = path / "trace" / "run.json"
    if not record_path.is_file():
        raise HarnessError(f"no trace/run.json in {path}")
    return json.loads(record_path.read_text(encoding="utf-8"))


def assert_study_run(run_dir: str | Path) -> dict[str, Any]:
    """Raise unless ``run_dir`` holds a study run; return its ``run.json`` with ``admitted_by`` added.

    A study run lies under data/v2/sandbox_runs, is a scenario run, and was admitted through a registry: its
    ``study`` block names the registry, the recipe hash in its manifest equals the block's, and that hash is in
    the registry file as read now (``admitted_by: "study_registry"``), or in the ``superseded`` list of an entry of
    the same kind because the recipe file was revised after the run (``admitted_by: "superseded_version"``); the
    entry's ``path`` is returned as ``admitted_recipe_path``. Runs made before the marker have no block
    and are admitted by the registry's legacy rule only (``admitted_by: "recipe_hash_legacy"``). In both cases the
    recipe has documentary provenance that was verified against the frozen tree (at least one provenance object,
    every one of them ok). Anything that feeds a reported number reads runs through this function.
    """
    path = Path(run_dir).resolve()
    record = _read_run(path, RUNS_PARENT)
    if record.get("kind", "scenario_run") != "scenario_run":
        raise HarnessError(f"kind is {record.get('kind')!r}, not a scenario run: {path}")
    if record.get("software_test") is not False:
        raise HarnessError(f"software_test is {record.get('software_test')!r}, not false: {path}")
    record["admitted_by"] = _study_admission(path, record, SCENARIO_KINDS, legacy=True)
    checks = record.get("provenance_check")
    if not isinstance(checks, list) or not checks or not all(isinstance(c, dict) and c.get("ok") is True for c in checks):
        raise HarnessError(f"the recipe's provenance was not verified against the frozen tree: {path}")
    return record


def assert_tool_run(run_dir: str | Path) -> dict[str, Any]:
    """Raise unless ``run_dir`` holds a study run of a third-party tool; return its ``run.json`` with ``admitted_by``.

    Such a run lies under data/v2/tool_runs, says ``kind: "tool_run"``, was admitted through a registry (as
    above; there is no legacy rule), scanned the target at exactly the commit its recipe names, and carries the
    verification record that binds what was installed and run to the fetched artefact: ``ok``, the artefact's
    hash, the distribution's name and version, the number of files compared, the entry point.
    """
    path = Path(run_dir).resolve()
    record = _read_run(path, TOOL_PARENT)
    if record.get("kind") != "tool_run":
        raise HarnessError(f"kind is {record.get('kind')!r}, not tool_run: {path}")
    if record.get("software_test") is not False:
        raise HarnessError(f"software_test is {record.get('software_test')!r}, not false: {path}")
    record["admitted_by"] = _study_admission(path, record, TOOL_KINDS, legacy=False)
    target = record.get("target") or {}
    if not target.get("sha") or target.get("head") != target.get("sha"):
        raise HarnessError(f"the target was not fetched at the recipe's commit: {path}")
    tool = record.get("tool") or {}
    check = tool.get("install_verification")
    if (not isinstance(check, dict) or check.get("ok") is not True or check.get("mismatches") or not tool.get("source_hash")
            or not isinstance(check.get("entry_point"), dict) or not check["entry_point"].get("path")
            or not isinstance(check.get("files_compared"), int) or check["files_compared"] < 1
            or not (check.get("artifact") or {}).get("sha256") and not check.get("tree_sha256")):  # fmt: skip
        raise HarnessError(f"no verification that the installed tool is the fetched artefact: {path}")
    return record


def phase_margin(store_space: dict[str, dict[str, int]], tmp_bytes: int, tmp_inodes: int) -> dict[str, int]:
    """The accounting margin of one phase, in bytes, from its writable stores and its fresh /tmp (see the constants)."""
    free_bytes = sum(v["free_bytes"] for v in store_space.values()) + tmp_bytes
    free_inodes = sum(v["free_inodes"] for v in store_space.values()) + tmp_inodes
    parts = {"constant": MARGIN_CONSTANT_MB * MIB, "data": -(-free_bytes // MARGIN_DATA_DIVISOR), "inodes": free_inodes * MARGIN_PER_INODE_BYTES}
    return {**parts, "total": sum(parts.values())}


def phase_memory_limit(limits: dict[str, float], store_space: dict[str, dict[str, int]],
                       memory_total_mb: float | None = None, fresh_tmp: bool = True) -> tuple[int, dict[str, Any]]:  # fmt: skip
    """Memory limit of one phase, in bytes, and what it is made of (SCHEMA.md A13 rules 1 to 3, third addendum).

    tmpfs pages are charged to the memory cgroup of the container that writes them; pages an earlier phase wrote
    are not charged to a later one. The calculated limit is ``limits.memory_mb`` + the capacity of the phase's
    fresh ``/tmp`` + the free bytes, measured just before the phase, of every persistent tmpfs store it mounts
    writable + the margin (``phase_margin``: a constant, a data term, and a term for the inodes the phase can still
    create). ``limits.memory_mb`` is thus what processes keep when those stores are full. ``memory_total_mb`` (the
    scenario phase of a recipe that sets ``limits.memory_total_mb``) replaces the calculated limit; the components are
    recorded all the same.
    """
    # a phase whose /tmp is a store (build, scenario) has it among store_space, measured like the others
    tmp_bytes, tmp_inodes = (int(limits["tmp_mb"]) * MIB, int(limits["store_inodes"])) if fresh_tmp else (0, 0)
    margin = phase_margin(store_space, tmp_bytes, tmp_inodes)
    components: dict[str, Any] = {
        "memory_mb": int(limits["memory_mb"]) * MIB, "tmp": tmp_bytes, "tmp_inodes": tmp_inodes, "margin": margin["total"],
        "margin_parts": margin, "stores": {target: dict(space) for target, space in sorted(store_space.items())},
    }  # fmt: skip
    calculated = components["memory_mb"] + tmp_bytes + margin["total"] + sum(v["free_bytes"] for v in store_space.values())
    components.update({"calculated_bytes": calculated, "basis": "calculated"})
    if memory_total_mb is None:
        return calculated, components
    components.update({"basis": "memory_total_mb", "memory_total_mb": int(memory_total_mb) * MIB})
    return int(memory_total_mb) * MIB, components


PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6), b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}


def pcap_packet_times(path: Path) -> dict[str, Any]:
    """First and last packet time of a pcap file, read from the record headers only (no payload is looked at).

    ``valid_header`` is false for a file that does not start with a pcap header; ``truncated_tail`` says that the
    last record is cut off, which is what a capture at its file-size cap looks like.
    """
    out: dict[str, Any] = {"valid_header": False, "packets": 0, "first_packet_utc": None, "last_packet_utc": None, "truncated_tail": False}
    size = path.stat().st_size if path.is_file() else 0
    if size < 24:
        return out
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if bytes(data[:4]) not in PCAP_MAGICS:
            return out
        endian, unit = PCAP_MAGICS[bytes(data[:4])]
        out["valid_header"] = True
        header = struct.Struct(endian + "IIII")
        offset, first, last = 24, None, None
        while offset < size:
            if offset + 16 > size:
                out["truncated_tail"] = True
                break
            seconds, fraction, included, _ = header.unpack_from(data, offset)
            if offset + 16 + included > size:
                out["truncated_tail"] = True
                break
            last = seconds + fraction * unit
            first = last if first is None else first
            out["packets"] += 1
            offset += 16 + included
    stamp = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="microseconds")  # noqa: E731
    out.update({"first_packet_utc": stamp(first) if first is not None else None, "last_packet_utc": stamp(last) if last is not None else None})
    return out


def capture_final_state(stats: dict[str, Any], pcap: Path, cap_bytes: int, proof: dict[str, Any] | None = None) -> None:
    """Size, cap and unread packets of a capture that has stopped, added to its statistics."""
    size = pcap.stat().st_size if pcap.exists() else 0
    received, captured = stats.get("received"), stats.get("captured")
    if received is not None and captured is not None:  # matched the filter but never read by tcpdump: not in the pcap
        exempt = False
        if isinstance(proof, dict) and proof.get("quiescent"):
            attempts = proof.get("attempts")
            if isinstance(attempts, list) and attempts:
                last_attempt = attempts[-1]
                if isinstance(last_attempt, dict):
                    cr = last_attempt.get("capture_received")
                    cc = last_attempt.get("capture_captured")
                    if (
                        isinstance(cr, (list, tuple)) and len(cr) >= 2
                        and isinstance(cc, (list, tuple)) and len(cc) >= 2
                        and all(isinstance(x, int) and not isinstance(x, bool) for x in (cr[0], cr[1], cc[0], cc[1]))
                        and cr[0] == cr[1] == cc[0] == cc[1]
                    ):
                        n = cr[0]
                        if captured >= n:
                            exempt = True
        if exempt:
            stats["unprocessed_at_stop"] = 0
            stats["unprocessed_post_quiescence"] = max(0, received - captured)
        else:
            stats["unprocessed_at_stop"] = max(0, received - captured)
            stats["unprocessed_post_quiescence"] = 0
    else:
        stats["unprocessed_at_stop"] = None
        stats["unprocessed_post_quiescence"] = None
    stats.update({"pcap_bytes": size, "pcap_cap_bytes": cap_bytes, "reached_cap": size >= cap_bytes - 65536})


def save_capped_log(text: str, path: Path, cap: int = SIDECAR_LOG_CAP) -> dict[str, Any]:
    """Write a container log under a byte cap. Over the cap: head, a note, every omitted fatal-state line, tail."""
    data = text.encode("utf-8", errors="replace")
    info: dict[str, Any] = {"collected": True, "bytes": len(data), "truncated": len(data) > cap}
    if len(data) > cap:
        half = cap // 2
        head, middle, tail = data[:half], data[half:-half], data[-half:]
        kept = [ln for ln in middle.split(b"\n") if PROXY_FATAL_LOG_MARKER.encode() in ln]
        note = f"\n[aibom harness: {len(middle)} bytes omitted here; {len(kept)} fatal-state line(s) of the omitted part follow]\n"
        data = head + note.encode() + b"".join(ln + b"\n" for ln in kept) + tail
    path.write_bytes(data)
    info["saved_bytes"] = len(data)
    return info


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def build_manifest(run_dir: Path) -> list[dict[str, Any]]:
    """sha256 and size of every regular file under the run directory. Symlinks are listed, never followed."""
    entries: list[dict[str, Any]] = []
    for root, dirs, files in os.walk(run_dir, followlinks=False):
        dirs.sort()
        for name in sorted(files + [d for d in dirs if (Path(root) / d).is_symlink()]):
            path = Path(root) / name
            rel = path.relative_to(run_dir).as_posix()
            if rel == "manifest.json":
                continue
            st = path.lstat()
            if stat.S_ISLNK(st.st_mode):
                entries.append({"path": rel, "type": "symlink", "target": os.readlink(path)})
            elif stat.S_ISREG(st.st_mode):
                entries.append({"path": rel, "type": "file", "size": st.st_size, "sha256": sha256_file(path)})
            else:
                entries.append({"path": rel, "type": "other", "mode": oct(st.st_mode)})
    return entries


def store_headroom(soft_mb: int, soft_inodes: int) -> tuple[int, int]:
    """A14 revision: headroom above a recipe size, in MiB (rounded up) and inodes: max(128 MiB, 10 %), max(2048, 5 %)."""
    headroom_bytes = max(STORE_HEADROOM_MIN_BYTES, math.ceil(soft_mb * MIB * STORE_HEADROOM_FRACTION))
    return -(-headroom_bytes // MIB), max(STORE_HEADROOM_MIN_INODES, math.ceil(soft_inodes * STORE_HEADROOM_INODE_FRACTION))


class StoreSampler(threading.Thread):
    """Free bytes and free inodes of the writable stores during a phase (SCHEMA.md A14 and its addendum).

    One ``docker exec`` in the holder for the whole phase: the image's interpreter in isolated mode runs a fixed loop
    that prints one ``statvfs`` reading of every store per ``interval_s``, stamped with the time of the holder's
    kernel (the Docker VM's clock, the one Layer N and the packets are on); nothing of the observed code is involved.
    The loop ends when its standard input is closed (``stop``) or after ``max_s``. Each reading is compared with the
    store's soft limit (A14 revision: used bytes or inodes above the recipe size); the first one over it is ``hit``.

    Coverage is checked, not assumed: the first reading must arrive before the phase starts (``wait_first``); a
    malformed line, an end of the loop before ``stop``, an exit status other than 0, or more than
    ``SAMPLER_MAX_GAP_S`` without a reading (``check``) is a ``problem``, and the phase is an instrument failure.
    The reading taken after the phase (``feed_final``) counts for the limit, not for the interval statistics.
    """

    PROGRAM = (
        "import json,os,select,sys,time\n"
        "iv,end=float(sys.argv[1]),time.time()+float(sys.argv[2])\n"
        "while time.time()<end:\n"
        "    t=time.time()\n"
        "    print(json.dumps({'t':t,'s':{p:(lambda v:[v.f_bavail*v.f_frsize,v.f_favail])(os.statvfs(p)) for p in sys.argv[3:]}}),flush=True)\n"
        "    if select.select([sys.stdin],[],[],max(0.0,iv-(time.time()-t)))[0] and not sys.stdin.read(1):\n"
        "        break\n"
    )

    def __init__(self, sb: "Sandbox", targets: list[str], max_s: float, interval_s: float = STORE_SAMPLE_INTERVAL_S) -> None:
        super().__init__(daemon=True)
        self.targets, self.interval_s = targets, interval_s
        self.limits = {t: dict(sb.store_limits[t]) for t in targets}
        self.minimum: dict[str, dict[str, Any]] = {t: {"free_bytes": None, "free_inodes": None, "largest_drop": 0, "last": None} for t in targets}
        self.first_over: dict[str, dict[str, Any] | None] = {t: None for t in targets}
        self.times: list[float] = []  # VM-clock times of the loop's readings
        self.final_time: float | None = None  # the reading after the phase
        self.last_seen = time.monotonic()  # host monotonic time of the last line, for the gap check while the phase runs
        self.problem: str | None = None
        self.stopping = False
        self.hit: dict[str, Any] | None = None
        self.proc = subprocess.Popen(
            ["docker", "exec", "-i", "-u", RUNNER, sb.holder, PYTHON, "-I", "-c", self.PROGRAM, str(interval_s), str(int(max_s)), *targets],
            env=client_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )  # fmt: skip

    def _fail(self, problem: str) -> None:
        if self.problem is None:
            self.problem = problem

    def run(self) -> None:
        for line in self.proc.stdout:  # type: ignore[union-attr]
            try:
                sample = json.loads(line)
                stamp, stores = float(sample["t"]), sample["s"]
                stores = {t: [int(stores[t][0]), int(stores[t][1])] for t in self.targets}
            except (ValueError, KeyError, TypeError, IndexError):
                self._fail(f"malformed sampler output: {line[:120]!r}")
                continue
            if self.times and stamp - self.times[-1] > SAMPLER_MAX_GAP_S:
                self._fail(f"{stamp - self.times[-1]:.2f} s between two samples")
            self.last_seen = time.monotonic()
            self.times.append(stamp)
            self.feed(stamp, stores)
        if not self.stopping:
            self._fail("the sampler ended while the phase was running")

    def feed(self, stamp: float, stores: dict[str, list[int]]) -> None:
        """One reading: kept in the minima and the largest drop, compared with the soft limits."""
        utc = datetime.fromtimestamp(stamp, timezone.utc).isoformat(timespec="microseconds")
        for target in self.targets:
            free_bytes, free_inodes = int(stores[target][0]), int(stores[target][1])
            low = self.minimum[target]
            low["free_bytes"] = free_bytes if low["free_bytes"] is None else min(low["free_bytes"], free_bytes)
            low["free_inodes"] = free_inodes if low["free_inodes"] is None else min(low["free_inodes"], free_inodes)
            if low["last"] is not None:
                low["largest_drop"] = max(low["largest_drop"], low["last"] - free_bytes)
            low["last"] = free_bytes
            what = self.over_limit(target, free_bytes, free_inodes)
            if what and self.first_over[target] is None:
                limit = self.limits[target]
                self.first_over[target] = {"utc": utc, "what": what, "used_bytes": limit["hard_bytes"] - free_bytes,
                                           "used_inodes": limit["hard_inodes"] - free_inodes, "free_bytes": free_bytes, "free_inodes": free_inodes}  # fmt: skip
                if self.hit is None:
                    self.hit = {"store": target, **self.first_over[target]}

    def over_limit(self, target: str, free_bytes: int, free_inodes: int) -> str | None:
        """"bytes" or "inodes" when the store holds more than its soft limit (its recipe size), else None."""
        limit = self.limits[target]
        if limit["hard_bytes"] - free_bytes > limit["soft_bytes"]:
            return "bytes"
        return "inodes" if limit["hard_inodes"] - free_inodes > limit["soft_inodes"] else None

    def feed_final(self, stamp: float, stores: dict[str, list[int]]) -> None:
        self.final_time = stamp
        self.feed(stamp, stores)

    def wait_first(self, max_s: float = 5.0) -> bool:
        """Wait until the first reading has arrived (the ``docker exec`` takes some tens of milliseconds to start)."""
        deadline = time.monotonic() + max_s
        while not self.times and time.monotonic() < deadline and self.proc.poll() is None and self.problem is None:
            time.sleep(0.01)
        if not self.times:
            self._fail("no first sample before the phase was to start")
        return bool(self.times) and self.problem is None

    def check(self) -> str | None:
        """While the phase runs: the sampler is alive and its last reading is recent. Returns the problem, if any."""
        if self.problem is None and time.monotonic() - self.last_seen > SAMPLER_MAX_GAP_S:
            self._fail(f"no sample for more than {SAMPLER_MAX_GAP_S} s")
        if self.problem is None and self.proc.poll() is not None:
            self._fail(f"the sampler exited early with status {self.proc.returncode}")
        return self.problem

    def stop(self) -> None:
        # End of input ends the loop in the holder (a killed docker client alone would leave it running there)
        self.check()  # coverage up to this moment
        self.stopping = True
        try:
            self.proc.stdin.close()  # type: ignore[union-attr]
            self.proc.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.join(timeout=10)
        if self.proc.returncode != 0:
            self._fail(f"the sampler ended with status {self.proc.returncode}")

    def record(self) -> dict[str, Any]:
        gaps = [b - a for a, b in zip(self.times, self.times[1:])]  # the loop's readings only: the final one is apart
        iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="microseconds") if t is not None else None  # noqa: E731
        return {
            "interval_s": self.interval_s, "samples": len(self.times), "max_gap_allowed_s": SAMPLER_MAX_GAP_S,
            "interval_achieved_s": {"mean": round(sum(gaps) / len(gaps), 4) if gaps else None, "max": round(max(gaps), 4) if gaps else None},
            "first_sample_utc": iso(self.times[0]) if self.times else None, "last_sample_utc": iso(self.times[-1]) if self.times else None,
            "final_reading_utc": iso(self.final_time), "problem": self.problem,
            "largest_drop_free_bytes": max((m["largest_drop"] for m in self.minimum.values()), default=0),
            "stores": {t: {**self.limits[t], "min_free_bytes": self.minimum[t]["free_bytes"], "min_free_inodes": self.minimum[t]["free_inodes"],
                           "max_used_bytes": None if self.minimum[t]["free_bytes"] is None else self.limits[t]["hard_bytes"] - self.minimum[t]["free_bytes"],
                           "max_used_inodes": None if self.minimum[t]["free_inodes"] is None else self.limits[t]["hard_inodes"] - self.minimum[t]["free_inodes"],
                           "largest_drop_free_bytes": self.minimum[t]["largest_drop"], "first_over_soft_limit": self.first_over[t]} for t in self.targets},
        }  # fmt: skip


class _CappedCopy(threading.Thread):
    """Copy a pipe to a file up to a cap, then keep draining so the writer never blocks."""

    def __init__(self, pipe, path: Path, cap: int) -> None:
        super().__init__(daemon=True)
        self._pipe, self._path, self._cap = pipe, path, cap
        self.truncated = False

    def run(self) -> None:
        written = 0
        with open(self._path, "wb") as out:
            for block in iter(lambda: self._pipe.read(65536), b""):
                room = self._cap - written
                if room > 0:
                    out.write(block[:room])
                    written += min(len(block), room)
                if len(block) > room:
                    self.truncated = True


def _norm_caps(caps: list[str] | None) -> list[str]:
    return sorted(c.removeprefix("CAP_") for c in caps or [])


def normalize_declared_outputs(only: Any) -> tuple[dict[str, int], dict[str, dict[str, Any]]]:
    """Return (declared_files, declared_dirs) from an 'only' spec."""
    declared_files: dict[str, int] = {}
    declared_dirs: dict[str, dict[str, Any]] = {}
    if isinstance(only, dict):
        declared_files = dict(only)
    elif isinstance(only, (list, tuple)):
        for item in only:
            if "path" in item:
                declared_files[item["path"]] = item.get("cap_bytes", item.get("max_mb", 0) * 1024 * 1024)
            elif "dir" in item:
                declared_dirs[item["dir"]] = {
                    "dir": item["dir"],
                    "max_files": item["max_files"],
                    "cap_bytes": item.get("cap_bytes", item.get("max_mb", 0) * 1024 * 1024),
                }
    return declared_files, declared_dirs


def _finalize_declared(result: dict[str, Any], declared_files: dict[str, int],
                       declared_dirs: dict[str, dict[str, Any]],
                       file_state: dict[str, dict[str, Any]],
                       dir_state: dict[str, dict[str, Any]]) -> None:
    declared: dict[str, dict[str, Any]] = {}
    for name, f_data in file_state.items():
        f_classes = f_data["refusal_classes"]
        if "not_regular" in f_classes:
            declared[name] = {"state": "not_regular", "reason": f_data.get("reason", "not_regular")}
        elif "duplicate" in f_classes:
            declared[name] = {"state": "duplicate"}
        elif "over_cap" in f_classes:
            declared[name] = {"state": "over_cap", "bytes": f_data.get("bytes"), "cap_bytes": declared_files[name]}
        elif f_data.get("state") == "exported":
            declared[name] = {"state": "exported", "bytes": f_data.get("bytes", 0)}
        else:
            declared[name] = {"state": "missing"}

    for d_name, ds in dir_state.items():
        d_classes = ds["refusal_classes"]
        # Precedence: not_regular / duplicate before over_cap; partially refused directory is never completed
        if "not_regular" in d_classes:
            declared[d_name] = {
                "state": "not_regular",
                "files": ds["files"],
                "bytes": ds["bytes"],
                "refusal_classes": sorted(d_classes),
            }
        elif "duplicate" in d_classes:
            declared[d_name] = {
                "state": "duplicate",
                "files": ds["files"],
                "bytes": ds["bytes"],
                "refusal_classes": sorted(d_classes),
            }
        elif "over_cap" in d_classes:
            declared[d_name] = {
                "state": "over_cap",
                "files": ds["files"],
                "bytes": ds["bytes"],
                "refusal_classes": sorted(d_classes),
            }
        elif ds["files"] == 0:
            declared[d_name] = {
                "state": "missing",
                "files": 0,
                "bytes": 0,
                "refusal_classes": ["missing"],
            }
        else:
            declared[d_name] = {
                "state": "exported",
                "files": ds["files"],
                "bytes": ds["bytes"],
            }
    result["declared"] = declared


def apply_skipped(result: dict[str, Any], skipped: list[Any],
                  declared_files: dict[str, int], declared_dirs: dict[str, dict[str, Any]]) -> None:
    result["skipped"] = skipped
    if "declared" not in result:
        return
    refused = result.setdefault("refused", [])

    file_state: dict[str, dict[str, Any]] = {}
    for name in declared_files:
        existing = result["declared"].get(name, {})
        classes = set(existing.get("refusal_classes", []))
        if existing.get("state") in ("not_regular", "duplicate", "over_cap"):
            classes.add(existing["state"])
        file_state[name] = {
            "state": existing.get("state", "missing"),
            "bytes": existing.get("bytes"),
            "refusal_classes": classes,
        }

    dir_state: dict[str, dict[str, Any]] = {}
    for d_name in declared_dirs:
        existing = result["declared"].get(d_name, {})
        classes = set(existing.get("refusal_classes", []))
        if existing.get("state") in ("not_regular", "duplicate", "over_cap"):
            classes.add(existing["state"])
        dir_state[d_name] = {
            "files": existing.get("files", 0),
            "bytes": existing.get("bytes", 0),
            "refusal_classes": classes,
            "refused_members": [],
        }

    for item in skipped:
        if isinstance(item, str):
            try:
                rec = json.loads(item)
            except Exception:
                continue
        elif isinstance(item, dict):
            rec = item
        else:
            continue
        if not isinstance(rec, dict):
            continue
        reason = rec.get("reason")
        path_str = rec.get("path")
        if not reason or not path_str or not isinstance(path_str, str):
            continue

        if reason in ("over_file_cap", "over_files_cap", "over_bytes_cap", "over_total_cap"):
            refusal_class = "over_cap"
        elif reason == "duplicate":
            refusal_class = "duplicate"
        else:
            refusal_class = "not_regular"

        rel_p = PurePosixPath(path_str)

        if path_str in declared_files:
            file_state[path_str]["refusal_classes"].add(refusal_class)
            file_state[path_str]["reason"] = reason
            if "size" in rec:
                file_state[path_str]["bytes"] = rec["size"]
            elif "bytes" in rec:
                file_state[path_str]["bytes"] = rec["bytes"]
            if path_str not in refused:
                refused.append(path_str)

        for d_name in declared_dirs:
            d_posix = PurePosixPath(d_name)
            if rel_p == d_posix or (rel_p.is_relative_to(d_posix) and rel_p != d_posix):
                dir_state[d_name]["refusal_classes"].add(refusal_class)
                dir_state[d_name]["refused_members"].append(path_str)
                if path_str not in refused:
                    refused.append(path_str)

    _finalize_declared(result, declared_files, declared_dirs, file_state, dir_state)


def consume_export_stream(tar_fileobj: Any, dest: Path, cap: int, max_files: int,
                          allowed_top: set[str] | None = None, only: Any = None,
                          skipped: list[str] | None = None) -> dict[str, Any]:
    declared_files, declared_dirs = normalize_declared_outputs(only)
    has_only = only is not None
    copied = total = 0
    refused: list[str] = []

    file_state: dict[str, dict[str, Any]] = {
        name: {
            "state": "missing",
            "bytes": None,
            "refusal_classes": set(),
        }
        for name in declared_files
    }
    dir_state: dict[str, dict[str, Any]] = {
        d: {
            "files": 0,
            "bytes": 0,
            "refusal_classes": set(),
            "refused_members": [],
        }
        for d in declared_dirs
    }

    with tarfile.open(fileobj=tar_fileobj, mode="r|") as tar:
        for member in tar:
            rel = Path(member.name)
            out = dest / rel
            rel_posix = PurePosixPath(member.name)
            is_invalid_path = (rel_posix.is_absolute() or ".." in rel_posix.parts or not rel_posix.parts
                                or (allowed_top is not None and rel_posix.parts[0] not in allowed_top))

            if has_only and member.name in declared_files:
                file_cap = declared_files[member.name]
                if not member.isreg() or is_invalid_path or out.exists():
                    refused.append(member.name)
                    if out.exists():
                        file_state[member.name]["refusal_classes"].add("duplicate")
                    else:
                        file_state[member.name]["refusal_classes"].add("not_regular")
                        file_state[member.name]["reason"] = "not_regular"
                    continue
                if member.size > file_cap:
                    refused.append(member.name)
                    file_state[member.name]["refusal_classes"].add("over_cap")
                    file_state[member.name]["bytes"] = member.size
                    continue
                if member.size > cap or total + member.size > cap or copied >= max_files:
                    raise HarnessError(f"trace export exceeds its cap of {cap} bytes at {member.name!r}")
                out.parent.mkdir(parents=True, exist_ok=True)
                source, left = tar.extractfile(member), member.size
                with open(out, "wb") as fh:
                    while left > 0:
                        block = source.read(min(left, 1024 * 1024))
                        if not block:
                            break
                        fh.write(block)
                        left -= len(block)
                total += member.size
                copied += 1
                file_state[member.name]["state"] = "exported"
                file_state[member.name]["bytes"] = member.size
                continue

            matching_dir = None
            if has_only:
                for d_name in declared_dirs:
                    d_posix = PurePosixPath(d_name)
                    if rel_posix.is_relative_to(d_posix) and rel_posix != d_posix:
                        matching_dir = d_name
                        break

            if matching_dir is not None:
                d_spec = declared_dirs[matching_dir]
                ds = dir_state[matching_dir]
                if member.isdir():
                    continue
                if not member.isreg() or is_invalid_path or out.exists():
                    refused.append(member.name)
                    ds["refused_members"].append(member.name)
                    if out.exists():
                        ds["refusal_classes"].add("duplicate")
                    else:
                        ds["refusal_classes"].add("not_regular")
                    continue
                if ds["files"] + 1 > d_spec["max_files"]:
                    refused.append(member.name)
                    ds["refused_members"].append(member.name)
                    ds["refusal_classes"].add("over_cap")
                    continue
                if ds["bytes"] + member.size > d_spec["cap_bytes"]:
                    refused.append(member.name)
                    ds["refused_members"].append(member.name)
                    ds["refusal_classes"].add("over_cap")
                    continue
                if member.size > cap or total + member.size > cap or copied >= max_files:
                    raise HarnessError(f"trace export exceeds its cap of {cap} bytes at {member.name!r}")
                out.parent.mkdir(parents=True, exist_ok=True)
                source, left = tar.extractfile(member), member.size
                with open(out, "wb") as fh:
                    while left > 0:
                        block = source.read(min(left, 1024 * 1024))
                        if not block:
                            break
                        fh.write(block)
                        left -= len(block)
                total += member.size
                copied += 1
                ds["files"] += 1
                ds["bytes"] += member.size
                continue

            if has_only:
                refused.append(member.name)
                continue

            if member.isdir():
                continue
            if not member.isreg() or is_invalid_path or out.exists():
                refused.append(member.name)
                continue
            if member.size > cap or total + member.size > cap or copied >= max_files:
                raise HarnessError(f"trace export exceeds its cap of {cap} bytes at {member.name!r}")
            out.parent.mkdir(parents=True, exist_ok=True)
            source, left = tar.extractfile(member), member.size
            with open(out, "wb") as fh:
                while left > 0:
                    block = source.read(min(left, 1024 * 1024))
                    if not block:
                        break
                    fh.write(block)
                    left -= len(block)
            total += member.size
            copied += 1

    result: dict[str, Any] = {"files": copied, "bytes": total, "cap_bytes": cap, "refused": refused, "skipped": []}
    if has_only:
        _finalize_declared(result, declared_files, declared_dirs, file_state, dir_state)

    if skipped:
        apply_skipped(result, skipped, declared_files, declared_dirs)
    return result


# --------------------------------------------------------------------------- the sandbox


class Sandbox:
    """Networks, sidecar, scenario namespace holder, capture sidecar and volumes of one run.

    ``network`` is ``"proxy"`` (internal bridge, recording proxy, per-run CA) or
    ``"gateway"`` (internal macvlan; the sidecar's SNI-checking pass-through, no
    TLS interception). Phases run in fresh containers that join the holder's
    network namespace and mount the per-run volumes they need.
    """

    def __init__(
        self,
        run_id: str,
        run_dir: Path,
        network: str,
        limits: dict[str, float] | None = None,
        allow_names: list[str] | None = None,
        python: str = images.DEFAULT_PYTHON,
        scenario_tag: str | None = None,
        extra_volumes: dict[str, tuple[str, int, int, str, str]] | None = None,
        use_addon: bool | None = None,
        capture_layout: str = "legacy",
        dns_rate: tuple[int, int] = (20, 100),
        dns_ttl: tuple[int, int, int] = (60, 3600, 30),
        platform: str | None = None,
        system_packages: tuple[SystemPackage, ...] = (),
    ) -> None:
        if not RUN_ID_RE.match(run_id):
            raise HarnessError(f"bad run id: {run_id!r}")
        if network not in ("proxy", "gateway"):
            raise HarnessError(f"bad network mode: {network!r}")
        images.validate_platform(platform)
        if platform and scenario_tag is not None:
            raise Refused("platform retry cannot override the scenario image tag")
        if system_packages and scenario_tag is not None:
            raise Refused("L1 layers cannot override the scenario base tag")
        self.system_packages = system_packages
        self.python = python
        self.platform = platform
        self.run_id, self.run_dir, self.network = run_id, run_dir, network
        self.limits = {**DEFAULT_LIMITS, **(limits or {})}
        self.allow_names = sorted(set(BUILTIN_ALLOW_NAMES) | set(allow_names or []))  # recipe additions: exact names only
        self.allow_suffixes = sorted(BUILTIN_ALLOW_SUFFIXES)
        self.use_addon = ADDON_PATH.exists() if use_addon is None else use_addon
        self.dns_rate, self.dns_ttl = dns_rate, dns_ttl
        self.nonce = secrets.token_hex(8)
        self.image_tags = {"sidecar": images.SIDECAR_TAG, "capture": images.CAPTURE_TAG,
                           "scenario": scenario_tag or images.scenario_tag(python)}  # fmt: skip
        if platform:
            self.image_tags["scenario_amd64"] = images.scenario_tag(python, platform)
        if system_packages:
            self.image_tags["scenario_l1"] = images.l1_layer_tag(python, system_packages, platform)
        self.image_ids: dict[str, str] = {}
        self.image_lock: dict[str, Any] = {}
        self.image_env: dict[str, str] = {}
        self.int_net = require_prefixed(f"aibom-int-{run_id}")
        self.ext_net = require_prefixed(f"aibom-ext-{run_id}")
        self.sidecar = require_prefixed(f"aibom-sidecar-{run_id}")
        self.holder = require_prefixed(f"aibom-scenario-{run_id}")
        self.capture = require_prefixed(f"aibom-capture-{run_id}")
        lim = self.limits
        # target: (volume name, size in MB, owner uid, mode, mount flags). tmpfs: memory of the Docker VM, hard ENOSPC.
        self.volumes: dict[str, tuple[str, int, int, str, str]] = {
            "/work/env": (f"aibom-env-{run_id}", int(lim["env_mb"]), RUNNER_UID, "0755", f"nosuid,nodev,nr_inodes={int(lim['store_inodes'])}"),
            "/work/hf": (f"aibom-hf-{run_id}", int(lim["hf_mb"]), RUNNER_UID, "0755", f"nosuid,nodev,nr_inodes={int(lim['store_inodes'])}"),
            "/src": (f"aibom-src-{run_id}", int(lim["src_mb"]), RUNNER_UID, "0755", "nosuid,nodev,nr_inodes=200000"),
            "/work/repo": (f"aibom-repo-{run_id}", int(lim["repo_mb"]), RUNNER_UID, "0755", f"nosuid,nodev,nr_inodes={int(lim['store_inodes'])}"),
            # Layer H events and the TLS key log: written by the observed code, forgeable by nature, own small quota
            "/trace": (f"aibom-tracehk-{run_id}", int(lim["trace_hk_mb"]), RUNNER_UID, "0755", "nosuid,nodev,noexec,nr_inodes=16384"),
            # Layer P: written by the tracer (root), mode 0700; the observed code cannot list, read or write it
            "/trace/p": (f"aibom-tracep-{run_id}", int(lim["trace_mb"]), 0, "0700", f"nosuid,nodev,noexec,nr_inodes={int(lim['trace_inodes'])}"),
        }  # fmt: skip
        # A14 addendum: /tmp of the build and the scenario phase is a store the holder sees (sampled, can censor); each
        # is emptied when its phase ends, as a container's own /tmp would vanish with it
        for label, target in PHASE_TMP.items():
            self.volumes[target] = (f"aibom-tmp{label}-{run_id}", int(lim["tmp_mb"]), 0, "1777", f"nosuid,nodev,nr_inodes={int(lim['store_inodes'])}")
        for target, (suffix, size_mb, uid, mode, flags) in (extra_volumes or {}).items():  # the tool-run mode adds its own
            self.volumes[target] = (require_prefixed(f"aibom-{suffix}-{run_id}"), int(size_mb), uid, mode, flags)
        # every store has a finite inode limit: without one, the slab of the files a phase may create is unbounded
        missing = [t for t, v in self.volumes.items() if "nr_inodes=" not in v[4]]
        if missing:
            raise HarnessError(f"a store without an inode limit: {missing}")
        # A14 revision: each store is created with its recipe size (the soft limit) plus headroom (the hard size). The
        # memory rule and the VM budget use the hard size; the sampler censors when use exceeds the soft size.
        self.store_limits: dict[str, dict[str, int]] = {}
        for target, (name, soft_mb, uid, mode, flags) in list(self.volumes.items()):
            soft_inodes = int(re.search(r"nr_inodes=(\d+)", flags).group(1))
            extra_mb, extra_inodes = store_headroom(soft_mb, soft_inodes)
            self.volumes[target] = (name, soft_mb + extra_mb, uid, mode, re.sub(r"nr_inodes=\d+", f"nr_inodes={soft_inodes + extra_inodes}", flags))
            self.store_limits[target] = {"soft_bytes": soft_mb * MIB, "soft_inodes": soft_inodes, "headroom_bytes": extra_mb * MIB,
                                         "headroom_inodes": extra_inodes, "hard_bytes": (soft_mb + extra_mb) * MIB,
                                         "hard_inodes": soft_inodes + extra_inodes}  # fmt: skip
        self.store_inodes = {target: limit["hard_inodes"] for target, limit in self.store_limits.items()}
        if capture_layout not in ("legacy", "per_phase"):
            raise HarnessError(f"bad capture layout: {capture_layout!r}")
        # "legacy": one capture for the whole run, capture.pcap (tool runs, the escape suite, runs made before A13).
        # "per_phase" (SCHEMA.md A13 rule 6): build.pcap around the build phase and run.pcap around the scenario phase,
        # one capture container at a time; scenario runs.
        self.capture_layout = capture_layout
        self.pcap_cap = int(lim["pcap_mb"]) * 1024 * 1024
        self.build_pcap_cap = int(lim["build_pcap_mb"]) * 1024 * 1024
        # tcpdump's kernel buffer (-B). The default libpcap buffer loses packets on a fast download of a few hundred
        # megabytes; a lost packet makes the run an instrument failure, so the buffer is a registered limit. The ring
        # is charged to the capture container, whose memory limit is the buffer plus a fixed overhead.
        self.capture_buffer_kib = int(lim["capture_buffer_kib"])
        self.capture_memory_mb = -(-self.capture_buffer_kib // 1024) + CAPTURE_OVERHEAD_MB
        self.subnet: ipaddress.IPv4Network | None = None
        self.sidecar_addr = self.scenario_addr = ""
        self.host_addrs: list[str] = []
        self.phases: list[PhaseResult] = []
        self.events: list[dict[str, Any]] = []
        self.budget_exceeded: dict[str, Any] | None = None
        self.strace_argv: list[str] | None = None  # set by preflight()
        self._strace_outputs: set[str] = set()
        self.exported: dict[str, Any] = {}
        self.capture_stats: dict[str, Any] = (
            {} if capture_layout == "legacy" else {"layout": "per_phase", "build": None, "run": None, "boundary_clean": False})
        # what the quiescence proofs saw (run.json: capture_boundary); boundary_clean becomes true only on that proof
        self.boundary: dict[str, Any] = {"build_container_removed": None, "before_build_capture_stop": None, "before_run_capture_start": None, "before_run_capture_stop": None}
        self._capture: dict[str, Any] | None = None  # the capture that is running now
        self.harness_source: dict[str, Any] | None = None  # set by up(): the snapshot of src/aibom_v2 the containers mount
        self.clock: dict[str, Any] = {"host_minus_observer_clock_s": None, "read_latency_s": None, "measured_utc": None, "notes": []}
        self.sidecar_log: dict[str, Any] = {"collected": False}
        self.host_output: dict[str, int] = {}
        self._lock_fh = None
        self._teardown_hook: Callable[[str], None] = lambda step: None  # tests deliver signals from here

    # ---- small helpers

    def _note(self, what: str, **extra: Any) -> None:
        self.events.append({"utc": utc_now(), "event": what, **extra})

    def _labels(self) -> list[str]:
        return ["--label", f"{LABEL_RUN}={self.run_id}", "--label", f"{LABEL_PID}={os.getpid()}", "--label", f"{LABEL_NONCE}={self.nonce}"]

    @property
    def source_dir(self) -> Path:
        """The run's snapshot of ``src/aibom_v2/`` (see ``snapshot_source``)."""
        return self.sandbox_dir / "source" / "aibom_v2"

    @property
    def tools_dir(self) -> Path:
        return self.source_dir / "sandbox" / "payloads"

    @property
    def bootstrap_dir(self) -> Path:
        return self.source_dir / "trace" / "bootstrap"

    @property
    def sandbox_dir(self) -> Path:
        return self.run_dir / "sandbox"

    @property
    def trace_dir(self) -> Path:
        return self.run_dir / "trace"

    @property
    def proxy_url(self) -> str:
        return f"http://{self.sidecar_addr}:{PROXY_PORT}"

    def base_env(self, xet_off: bool = True) -> dict[str, str]:
        """Variables every scenario-type phase gets, on top of the image's own. Recorded in run.json; none is a secret."""
        env = dict(self.image_env)
        env.update({
            "HOME": "/work/env/home",
            "HF_HOME": "/work/hf",
            "PIP_NO_CACHE_DIR": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "UV_NO_CACHE": "1",
            # every condition (design, registered settings): the system bundle without the proxy, the bundle that
            # also holds the per-run CA with it
            "SSL_CERT_FILE": CA_BUNDLE_IN_CONTAINER,
        })  # fmt: skip
        if self.capture_layout == "legacy":  # per phase, the key log is named by scenario_env(): build or run
            env["SSLKEYLOGFILE"] = "/trace/k/sslkeys.log"
        if xet_off:
            env["HF_HUB_DISABLE_XET"] = "1"
        if self.network == "proxy":
            env.update({name: self.proxy_url for name in PROXY_VARS})
            env.update({name: NO_PROXY_VALUE for name in NO_PROXY_VARS})
            env.update({name: CA_BUNDLE_IN_CONTAINER for name in CA_VARS})
        return env

    # ---- creation with verification (no pre-existing object is ever reused)

    def _assert_fresh(self) -> None:
        """Refuse to start if anything carrying this run's names or label exists."""
        pattern = re.compile(rf"^aibom-[a-z0-9-]+-{re.escape(self.run_id)}$")
        found: list[str] = []
        for kind, args in (("container", ["ps", "-a", "--format", "{{.Names}}"]), ("volume", ["volume", "ls", "--format", "{{.Name}}"]),
                           ("network", ["network", "ls", "--format", "{{.Name}}"])):  # fmt: skip
            labelled = set(docker(*args, "--filter", f"label={LABEL_RUN}={self.run_id}").stdout.split())
            found += [f"{kind} {n}" for n in sorted(set(docker(*args).stdout.split()) | labelled) if pattern.match(n) or n in labelled]
        if found:
            raise HarnessError(f"objects with this run's names already exist; refusing to reuse them: {found}")

    def _check_labels(self, labels: dict[str, str] | None, what: str) -> None:
        labels = labels or {}
        if labels.get(LABEL_RUN) != self.run_id or labels.get(LABEL_NONCE) != self.nonce:
            raise HarnessError(f"{what} does not carry this run's label and nonce: it was not created by this harness process")

    def _create_volume(self, target: str) -> None:
        name, size_mb, uid, mode, flags = self.volumes[target]
        options = f"size={size_mb}m,uid={uid},gid={uid},mode={mode},{flags}"
        docker("volume", "create", "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt", f"o={options}",
               *self._labels(), name)  # fmt: skip
        info = json.loads(docker("volume", "inspect", name).stdout)[0]
        self._check_labels(info.get("Labels"), f"volume {name}")
        if info.get("Driver") != "local" or info.get("Options") != {"type": "tmpfs", "device": "tmpfs", "o": options}:
            raise HarnessError(f"volume {name} is not the tmpfs volume that was requested: {info.get('Driver')} {info.get('Options')}")

    def _create_network(self, name: str, *args: str, internal: bool, driver: str, subnet: str | None = None) -> subprocess.CompletedProcess:
        proc = docker("network", "create", "--ipv6=false", "--driver", driver, *args, *self._labels(), name, check=False)
        if proc.returncode != 0:
            return proc
        info = json.loads(docker("network", "inspect", name).stdout)[0]
        self._check_labels(info.get("Labels"), f"network {name}")
        subnets = [c.get("Subnet") for c in info.get("IPAM", {}).get("Config") or []]
        if (info.get("Driver") != driver or info.get("Internal") is not internal or info.get("EnableIPv6")
                or (subnet and subnets != [subnet]) or info.get("Containers")):  # fmt: skip
            raise HarnessError(f"network {name} is not what was requested: {info.get('Driver')} internal={info.get('Internal')} {subnets}")
        return proc

    def _create_container(self, name: str, image_key: str, args: list[str], command: list[str], *, user: str,
                          cap_add: list[str], network: str) -> dict[str, Any]:  # fmt: skip
        """``docker create`` with the common hardening, then inspect: the container must be exactly what was asked for."""
        if image_key == "sidecar":
            # The mitmproxy base image declares VOLUME /home/mitmproxy/.mitmproxy: without a mount there Docker makes
            # an anonymous, unlabelled volume on the VM's disk for every container (the check below refuses one).
            args = ["--tmpfs", "/home/mitmproxy/.mitmproxy:rw,size=1m,mode=0700", *args]
        argv = [
            "create", "--name", require_prefixed(name), *self._labels(), "--network", network, "--user", user,
            "--read-only", "--cap-drop", "ALL", *[a for cap in cap_add for a in ("--cap-add", cap)],
            "--security-opt", "no-new-privileges", "--security-opt", SECCOMP, *args, self.image_ids[image_key], *command,
        ]  # fmt: skip
        if image_key == "scenario_amd64" or (image_key == "scenario_l1" and self.platform):
            argv[1:1] = ["--platform", self.platform]
        docker(*argv)
        info = json.loads(docker("inspect", name).stdout)[0]
        host, problems = info["HostConfig"], []
        self._check_labels(info["Config"].get("Labels"), f"container {name}")
        if info["Image"] != self.image_ids[image_key]:
            problems.append(f"image {info['Image']} is not the locked {self.image_ids[image_key]}")
        if host.get("Privileged") or not host.get("ReadonlyRootfs") or _norm_caps(host.get("CapDrop")) != ["ALL"]:
            problems.append("privileged, writable root filesystem or capabilities not dropped")
        if _norm_caps(host.get("CapAdd")) != sorted(cap_add):
            problems.append(f"capabilities added: {host.get('CapAdd')}, asked for {cap_add}")
        opts = host.get("SecurityOpt") or []
        if not any(o.startswith("no-new-privileges") for o in opts) or not any(o.startswith("seccomp=") and "unconfined" not in o[:24] for o in opts):
            problems.append("no-new-privileges or the seccomp profile is missing")
        if host.get("PortBindings") or host.get("PublishAllPorts") or host.get("ExtraHosts") or host.get("Devices"):
            problems.append("published ports, extra hosts or devices")
        own_volumes = {v[0] for v in self.volumes.values()}
        readonly_sources = (str(self.tools_dir), str(self.bootstrap_dir), str(self.source_dir))  # the run's snapshot only
        bound: set[str] = set()
        for bind in host.get("Binds") or []:  # what was asked for: only this run's volumes, its directory, read-only sources
            source, target, *mode = bind.split(":")
            source = source.removeprefix("/host_mnt")  # Docker Desktop's spelling of a path on the macOS side
            bound.add(target)
            if source in own_volumes or source.startswith(str(self.run_dir) + "/") or (source in readonly_sources and mode == ["ro"]):
                continue
            problems.append(f"unexpected bind {bind}")
        for mount in info.get("Mounts", []):  # what Docker made of it: nothing beyond the binds (no anonymous volume)
            if mount["Destination"] not in bound or "docker.sock" in mount.get("Source", ""):
                problems.append(f"unexpected mount {mount['Type']} {mount.get('Name') or mount.get('Source')} -> {mount['Destination']}")
        if problems:
            docker("rm", "--force", "--volumes", name, check=False)
            raise HarnessError(f"container {name} is not what was requested: {problems}")
        return {"name": name, "id": info["Id"], "image": info["Image"], "user": info["Config"].get("User"), "cap_add": sorted(cap_add),
                "created_utc": utc_now(), "image_env": info["Config"].get("Env"), "network_mode": host.get("NetworkMode"),
                "mounts": sorted(f"{m['Destination']}:{'rw' if m.get('RW') else 'ro'}" for m in info.get("Mounts", []))}  # fmt: skip

    # ---- bring-up

    def up(self) -> None:
        if sha256_file(SECCOMP_PROFILE) != SECCOMP_LOCK["sha256"]:
            raise HarnessError(f"{SECCOMP_PROFILE} does not have the sha256 recorded in seccomp.lock.json")
        self._lock_fh = images.lock_shared()  # an image build cannot swap the lock entries under a running sandbox
        self.image_lock = images.load_lock()
        if self.system_packages:
            images.validate_l1_layer(self.python, self.system_packages, self.image_lock, self.platform)
        for key, tag in self.image_tags.items():
            if key == "scenario_amd64" and self.image_lock["images"].get(tag, {}).get("platform") != self.platform:
                raise Refused(f"{tag} must be locked as {self.platform}; build it first")
            self.image_ids[key] = images.locked_image_id(tag, self.image_lock)
        image_env = json.loads(docker("image", "inspect", self.image_ids["scenario"], "--format", "{{json .Config.Env}}").stdout)
        self.image_env = dict(item.split("=", 1) for item in image_env)
        self._assert_fresh()
        self._check_memory_budget()
        self._check_host_space()
        for sub in ("sandbox", "logs", "trace/n", "trace/k"):
            (self.run_dir / sub).mkdir(parents=True, exist_ok=True)
        self.harness_source = snapshot_source(self.source_dir)
        # The sidecars' writers are non-root uids; a bind mount from macOS shows these directories as root-owned.
        (self.trace_dir / "n").chmod(0o777)
        (self.trace_dir / "k").chmod(0o777)
        self.host_addrs = self._host_addresses()
        self._create_networks()
        self._start_sidecar()
        if self.network == "proxy":
            self._install_ca()
        for target in self.volumes:
            self._create_volume(target)
        self._start_holder()
        if self.network == "gateway":
            self._add_default_route()
        self.measure_clock_skew()
        if self.capture_layout == "legacy":
            self._start_capture("legacy")
        self._note("up")

    def memory_budget_mb(self) -> dict[str, int]:
        """What this run's cgroups can hold at once, in MiB (SCHEMA.md A13 rule 4 and third addendum).

        The stores at full capacity, with the kernel memory their data and their inode limits can cost; one phase
        with ``memory_mb``, ``/tmp`` and the constant part of the margin (its store terms are the stores' own
        overhead, counted once); ``memory_total_mb`` instead when it is the larger (ruling (a)); the sidecar, one
        capture container, the holder, one harness helper (export or default route; never two at a time), the reserve.
        """
        # the phase-tmp stores are emptied when their phase ends, so at any moment one /tmp holds data: the phase part
        # below counts it (tmp_mb with its overhead), as it counts the fresh /tmp of the other phases
        counted = [t for t in self.volumes if t not in PHASE_TMP.values()]
        stores = sum(self.volumes[t][1] for t in counted)
        overhead = sum(self.volumes[t][1] * MIB // MARGIN_DATA_DIVISOR + self.store_inodes[t] * MARGIN_PER_INODE_BYTES for t in counted)
        # the largest /tmp a phase can have: the phase /tmp store at its hard size (a helper's fresh /tmp is the soft size)
        tmp_mb, tmp_inodes = self.volumes[PHASE_TMP["run"]][1], self.store_inodes[PHASE_TMP["run"]]
        phase = (int(self.limits["memory_mb"]) * MIB + tmp_mb * MIB + MARGIN_CONSTANT_MB * MIB
                 + tmp_mb * MIB // MARGIN_DATA_DIVISOR + tmp_inodes * MARGIN_PER_INODE_BYTES)  # fmt: skip
        parts = {"stores": stores, "store_overhead": -(-overhead // MIB),
                 "phase": max(-(-phase // MIB), int(self.limits.get("memory_total_mb") or 0)),
                 "sidecar": SIDECAR_MEMORY_MB, "capture": self.capture_memory_mb, "holder": HOLDER_MEMORY_MB,
                 "helper": HELPER_MEMORY_MB, "reserve": VM_RESERVE_MB}  # fmt: skip
        return {**parts, "total": sum(parts.values())}

    def _check_memory_budget(self) -> None:
        """tmpfs pages are RAM of the Docker VM: all bounded stores plus the memory limits must fit."""
        total_mb = int(docker("info", "--format", "{{.MemTotal}}").stdout.strip()) // (1024 * 1024)
        need = self.memory_budget_mb()
        if need["total"] > total_mb:
            raise HarnessError(
                f"limits need {need['total'] - VM_RESERVE_MB} MB (tmpfs stores {need['stores']} and their overhead {need['store_overhead']}, "
                f"phase memory with /tmp and margin {need['phase']}, sidecar {need['sidecar']}, capture {need['capture']}, "
                f"holder {need['holder']}, helper {need['helper']}) plus {VM_RESERVE_MB} MB reserve, "
                f"but the Docker VM has {total_mb} MB; lower the limits or give the VM more memory"
            )

    def _check_host_space(self) -> None:
        """Worst-case bytes this run can put on the host must fit in its free space, with a reserve."""
        mb = 1024 * 1024
        parts = {
            "pcap_cap": self.pcap_cap + (self.build_pcap_cap if self.capture_layout == "per_phase" else 0),
            "sidecar_files_cap": 3 * SIDECAR_FILE_CAP,
            "trace_export_cap": (self.volumes["/trace"][1] + self.volumes["/trace/p"][1]) * mb,
            "phase_logs_cap": MAX_PHASES * 2 * PHASE_LOG_CAP + 64 * mb,
            "tool_output_cap": self.volumes["/work/out"][1] * mb if "/work/out" in self.volumes else 0,  # tool runs only
        }
        worst = sum(parts.values())
        self.run_dir.mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(self.run_dir).free
        self.host_output = {**parts, "worst_case": worst, "reserve": HOST_RESERVE_BYTES, "free_at_start": free}
        if free < worst + HOST_RESERVE_BYTES:
            raise HarnessError(f"host output bound {worst} bytes plus reserve {HOST_RESERVE_BYTES} exceeds free space {free}")

    def _host_addresses(self) -> list[str]:
        """Addresses of this machine that no container may reach: its LAN address and Docker's host aliases."""
        found: set[str] = set()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.connect(("192.0.2.1", 9))  # UDP connect sends nothing; it only selects the outgoing interface
                found.add(probe.getsockname()[0])
            except OSError:
                pass  # no route at all: no LAN address to protect
        name = f"aibom-discover-{self.run_id}"
        self._create_container(name, "scenario", ["--entrypoint", "/usr/bin/getent"],
                               ["ahostsv4", "host.docker.internal", "gateway.docker.internal"], user=RUNNER, cap_add=[], network="bridge")  # fmt: skip
        out = docker("start", "-a", name, check=False).stdout
        docker("rm", "--force", "--volumes", name)
        for line in out.splitlines():
            if line.split():
                found.add(line.split()[0])
        return sorted(a for a in found if not ipaddress.ip_address(a).is_loopback)

    def _create_networks(self) -> None:
        proc = self._create_network(self.ext_net, internal=False, driver="bridge")
        if proc.returncode != 0:
            raise HarnessError(f"could not create the external network: {proc.stderr.strip()}")
        driver = "bridge" if self.network == "proxy" else "macvlan"
        extra = ["-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated"] if self.network == "proxy" else []
        rng = random.Random()
        last = ""
        for _ in range(40):
            subnet = ipaddress.ip_network((int(SUBNET_POOL.network_address) + rng.randrange(8192) * 8, 29))
            proc = self._create_network(self.int_net, "--internal", *extra, "--subnet", str(subnet), internal=True, driver=driver,
                                        subnet=str(subnet))  # fmt: skip
            if proc.returncode == 0:
                hosts = list(subnet.hosts())
                self.subnet, self.sidecar_addr, self.scenario_addr = subnet, str(hosts[1]), str(hosts[2])
                self._note("networks", internal=self.int_net, driver=driver, subnet=str(subnet), external=self.ext_net)
                return
            last = proc.stderr.strip()
            if "overlap" not in last.lower():
                break
        raise HarnessError(f"could not create the internal network: {last}")

    def _start_sidecar(self) -> None:
        allowlist = {"allow_names": self.allow_names, "allow_suffixes": self.allow_suffixes, "host_addresses": self.host_addrs}
        (self.sandbox_dir / "allowlist.json").write_text(json.dumps(allowlist, indent=1) + "\n", encoding="utf-8")
        (self.sandbox_dir / "resolv.conf").write_text("nameserver 127.0.0.1\noptions ndots:0\n", encoding="ascii")
        budget = int(self.limits["download_budget_bytes"])
        env = {
            "AIBOM_MODE": self.network,
            "AIBOM_RUN_ID": self.run_id,
            "AIBOM_INT_ADDR": self.sidecar_addr,
            "AIBOM_SCENARIO_ADDR": self.scenario_addr,
            "AIBOM_ALLOWLIST": "/etc/aibom/allowlist.json",
            "AIBOM_DOWNLOAD_BUDGET_BYTES": str(budget),
            "AIBOM_MAX_TOTAL_BYTES": str(budget),
            "AIBOM_MAX_REQUESTS_PER_MINUTE": str(int(self.limits["max_requests_per_minute"])),
            "AIBOM_MAX_CONCURRENT_FLOWS": str(int(self.limits["max_concurrent_flows"])),
            "AIBOM_HOST_ADDRESSES": ",".join(self.host_addrs),
            "AIBOM_TRACE_DIR": "/trace",
            "AIBOM_PROXY_PORT": str(PROXY_PORT),
            "AIBOM_DNS_RATE": str(self.dns_rate[0]),
            "AIBOM_DNS_BURST": str(self.dns_rate[1]),
            "AIBOM_DNS_TTL_FLOOR": str(self.dns_ttl[0]),
            "AIBOM_DNS_TTL_CEILING": str(self.dns_ttl[1]),
            "AIBOM_DNS_TTL_GRACE": str(self.dns_ttl[2]),
        }
        mounts = [
            "-v", f"{self.sandbox_dir / 'allowlist.json'}:/etc/aibom/allowlist.json:ro",
            "-v", f"{self.sandbox_dir / 'resolv.conf'}:/etc/resolv.conf:ro",
            "-v", f"{self.trace_dir / 'n'}:/trace/n",
        ]  # fmt: skip
        if self.network == "proxy" and self.use_addon:
            mounts += ["-v", f"{self.source_dir}:/opt/aibom/src/aibom_v2:ro"]
            env["AIBOM_ADDON"] = "/opt/aibom/src/aibom_v2/trace/proxy/addon.py"
        args = [
            "--pids-limit", "256", "--memory", f"{SIDECAR_MEMORY_MB}m", "--memory-swap", f"{SIDECAR_MEMORY_MB}m",
            "--ulimit", f"fsize={SIDECAR_FILE_CAP}:{SIDECAR_FILE_CAP}",
            "--sysctl", f"net.ipv4.ip_forward={1 if self.network == 'gateway' else 0}",
            "--sysctl", "net.ipv6.conf.all.disable_ipv6=1",
            "--tmpfs", "/run/aibom:rw,size=1m,mode=0755",
            "--tmpfs", "/run/aibom/nft:rw,size=1m,uid=10010,gid=10011,mode=0755",
            "--tmpfs", "/tmp:rw,size=64m",
            "--tmpfs", f"/var/lib/aibom-proxy:rw,size=8m,uid={UID_PROXY},gid={UID_PROXY},mode=0700",
            "--log-opt", "max-size=20m", "--log-opt", "max-file=2",
            *mounts, *[arg for k, v in env.items() for arg in ("-e", f"{k}={v}")],
        ]  # fmt: skip
        self._create_container(self.sidecar, "sidecar", args, [], user=ROOT, cap_add=["NET_ADMIN", "SETGID", "SETUID"], network=self.ext_net)
        docker("network", "connect", "--ip", self.sidecar_addr, self.int_net, self.sidecar)
        docker("start", self.sidecar)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if docker("exec", self.sidecar, "test", "-f", "/run/aibom/ready", check=False).returncode == 0:
                self._note("sidecar_ready", addon=self.use_addon and self.network == "proxy")
                return
            if not self._running(self.sidecar):
                break
            time.sleep(0.3)
        logs = docker("logs", "--tail", "60", self.sidecar, check=False)
        raise InstrumentFailure("sidecar did not become ready: " + (logs.stdout + logs.stderr)[-3000:])

    def _install_ca(self) -> None:
        """Per-run CA: the public certificate goes into the scenario's trust store; the key stays in the sidecar's tmpfs."""
        cert = ""
        for _ in range(50):
            proc = docker("exec", "-u", UID_PROXY, self.sidecar, "cat", "/var/lib/aibom-proxy/mitmproxy-ca-cert.pem", check=False)
            if proc.returncode == 0 and "END CERTIFICATE" in proc.stdout:
                cert = proc.stdout
                break
            time.sleep(0.2)
        if not cert or "PRIVATE KEY" in cert:
            raise InstrumentFailure("could not read the per-run CA certificate from the sidecar")
        name = f"aibom-tool-{self.run_id}"
        self._create_container(name, "scenario", ["--entrypoint", "/bin/cat"], [CA_BUNDLE_IN_CONTAINER], user=RUNNER, cap_add=[], network="none")
        base = docker("start", "-a", name).stdout
        docker("rm", "--force", "--volumes", name)
        (self.sandbox_dir / "aibom-run-ca.pem").write_text(cert, encoding="ascii")
        (self.sandbox_dir / "ca-bundle.crt").write_text(base.rstrip("\n") + "\n" + cert, encoding="ascii")
        (self.sandbox_dir / "gitconfig").write_text(
            f"[core]\n\thooksPath = /dev/null\n[safe]\n\tdirectory = /src\n\tdirectory = /work/repo\n[http]\n\tproxy = {self.proxy_url}\n",
            encoding="ascii",
        )
        self._note("ca_installed", sha256=hashlib.sha256(cert.encode()).hexdigest())

    def _mount_args(self, mounts: dict[str, bool], tools: bool, bootstrap: bool, network: bool) -> list[str]:
        args: list[str] = []
        for target, readonly in mounts.items():
            args += ["-v", f"{self.volumes[target][0]}:{target}{':ro' if readonly else ''}"]
        if self.network == "proxy" and network:
            args += [
                "-v", f"{self.sandbox_dir / 'ca-bundle.crt'}:{CA_BUNDLE_IN_CONTAINER}:ro",
                "-v", f"{self.sandbox_dir / 'aibom-run-ca.pem'}:/usr/local/share/ca-certificates/aibom-run-ca.crt:ro",
                "-v", f"{self.sandbox_dir / 'gitconfig'}:/etc/gitconfig:ro",
            ]  # fmt: skip
        if bootstrap:
            args += ["-v", f"{self.bootstrap_dir}:/opt/aibom/bootstrap:ro"]
        if tools:
            args += ["-v", f"{self.tools_dir}:/opt/aibom/tools:ro"]
        return args

    def _limits_args(self, memory_mb: int, pids: int, cpus: float, memory_bytes: int | None = None, tmp_store: str | None = None) -> list[str]:
        """Memory, pids, cpus and /tmp of a container. ``tmp_store``: /tmp is that per-run store (build and scenario
        phases, A14 addendum) instead of a fresh tmpfs of the container's own."""
        memory = str(int(memory_bytes)) if memory_bytes is not None else f"{memory_mb}m"
        # nocopy: an empty volume would otherwise be filled with whatever the image has in /tmp (root-owned leftovers of
        # its build in the Python 3.9 image), which the unprivileged user could then neither use nor remove
        tmp = (["-v", f"{self.volumes[tmp_store][0]}:/tmp:nocopy"] if tmp_store else
               ["--tmpfs", f"/tmp:rw,exec,nosuid,nodev,size={int(self.limits['tmp_mb'])}m,nr_inodes={int(self.limits['store_inodes'])},mode=1777"])  # fmt: skip
        return ["--pids-limit", str(pids), "--memory", memory, "--memory-swap", memory, "--cpus", str(cpus), *tmp, "--log-driver", "none"]

    def _start_holder(self) -> None:
        """An idle container that owns the network namespace and keeps the tmpfs volumes alive between phases."""
        args = [
            "--ip", self.scenario_addr, "--dns", self.sidecar_addr, "--dns-search", ".",
            # pids: sleep, plus the harness's own execs (store sampler, statvfs, key logs, counters), several at a time
            "--sysctl", "net.ipv6.conf.all.disable_ipv6=1", *self._limits_args(HOLDER_MEMORY_MB, HOLDER_PIDS, 0.5),
            *self._mount_args({target: target == "/src" for target in self.volumes}, tools=False, bootstrap=False, network=False),
            "--entrypoint", "/bin/sleep",
        ]  # fmt: skip
        self._create_container(self.holder, "scenario", args, ["infinity"], user=RUNNER, cap_add=[], network=self.int_net)
        docker("start", self.holder)

    def _add_default_route(self) -> None:
        """No-proxy path: a one-shot helper in the scenario's network namespace points the default route at the sidecar.

        Scenario containers never hold NET_ADMIN and cannot change the route.
        """
        name = f"aibom-route-{self.run_id}"
        limit = ["--memory", f"{HELPER_MEMORY_MB}m", "--memory-swap", f"{HELPER_MEMORY_MB}m", "--pids-limit", "8"]
        self._create_container(name, "sidecar", [*limit, "--entrypoint", "ip"], ["route", "add", "default", "via", self.sidecar_addr],
                               user=ROOT, cap_add=["NET_ADMIN"], network=f"container:{self.holder}")  # fmt: skip
        proc = docker("start", "-a", name, check=False)
        docker("rm", "--force", "--volumes", name)
        if proc.returncode != 0:
            raise InstrumentFailure(f"could not set the default route: {proc.stderr.strip()}")

    def store_space_at(self, targets: list[str]) -> tuple[float | None, dict[str, dict[str, int]]]:
        """``store_space`` and the holder's clock at the moment of the reading (the VM's, like the sampler's)."""
        program = ("import json,os,sys,time;print(json.dumps({'t':time.time(),'s':{t:(lambda v:[v.f_bavail*v.f_frsize,v.f_favail])"
                   "(os.statvfs(t)) for t in sys.argv[1:]}}))")  # fmt: skip
        for _ in range(3):
            proc = docker("exec", "-u", RUNNER, self.holder, PYTHON, "-I", "-c", program, *targets, check=False)
            try:
                data = json.loads(proc.stdout)
                return float(data["t"]), {t: {"free_bytes": int(data["s"][t][0]), "free_inodes": int(data["s"][t][1])} for t in targets}
            except (ValueError, KeyError, TypeError, IndexError):
                time.sleep(0.5)
        return None, self.store_space(targets)

    def store_space(self, targets: list[str]) -> dict[str, dict[str, int]]:
        """Free bytes and free inodes of the per-run tmpfs stores, as the kernel reports them now (A13 rule 1).

        Read by ``statvfs`` from the holder, the idle container that has every store mounted: the image's own
        interpreter, isolated mode, a fixed one-line program; nothing of the observed code is involved.
        """
        if not targets:
            return {}
        unknown = [t for t in targets if t not in self.volumes]
        if unknown:
            raise HarnessError(f"not a store of this run: {unknown}")
        program = ("import json,os,sys;print(json.dumps({t:(lambda v:[v.f_bavail*v.f_frsize,v.f_favail])(os.statvfs(t)) "
                   "for t in sys.argv[1:]}))")  # fmt: skip
        failures = []
        for attempt in range(3):  # a docker exec can fail transiently (seen once right after another exec ended)
            proc = docker("exec", "-u", RUNNER, self.holder, PYTHON, "-I", "-c", program, *targets, check=False)
            try:
                space = json.loads(proc.stdout)
                if failures:
                    self._note("store_space_retried", failures=failures)
                return {t: {"free_bytes": int(space[t][0]), "free_inodes": int(space[t][1])} for t in targets}
            except (ValueError, KeyError, TypeError, IndexError):
                failures.append({"exit": proc.returncode, "stderr": proc.stderr.strip()[-200:]})
                time.sleep(0.5)
        raise InstrumentFailure(f"could not measure the free space of {targets}: {failures}")

    def final_reading(self, sampler: "StoreSampler", targets: list[str]) -> dict[str, dict[str, int]]:
        """The reading after a sampled phase, with its time on the VM's clock, given to the sampler as its last sample.

        Without a time (three timed attempts failed) the untimed reading is kept for ``stores_after``; if it shows a
        store over its soft limit, that is an exhaustion without a censoring instant: the sampler's problem, hence an
        instrument failure (A14 addendum)."""
        stamp, after = self.store_space_at(targets)
        if stamp is not None:
            sampler.feed_final(stamp, {t: [v["free_bytes"], v["free_inodes"]] for t, v in after.items()})
        elif any(sampler.over_limit(t, v["free_bytes"], v["free_inodes"]) for t, v in after.items()):
            sampler._fail("the final reading is over a soft limit and has no time on the VM's clock")
        return after

    def clear_store(self, target: str) -> None:
        """Delete everything in a per-run store, from the holder as the unprivileged user (the phase's own files)."""
        proc = docker("exec", "-u", RUNNER, self.holder, "/usr/bin/find", target, "-mindepth", "1", "-delete", check=False)
        if proc.returncode != 0:
            listing = docker("exec", "-u", RUNNER, self.holder, "/usr/bin/find", target, "-mindepth", "1", "-printf", "%u:%g %m %p\n", check=False).stdout
            raise InstrumentFailure(f"could not empty {target}: {proc.stderr.strip()[-300:]}; left: {listing[-600:]}")
        self._note("store_cleared", store=target)

    def prepare_keylog(self, label: str) -> None:
        """An empty ``/trace/k/<label>.sslkeys.log`` before the captured phase starts (A13 third addendum).

        Whatever is at that path (a file or a link that earlier code put there) is removed and a new empty regular
        file is created without following links, by the holder's interpreter as the unprivileged user.
        """
        path = f"/trace/k/{label}.sslkeys.log"
        program = ("import os,sys;p=sys.argv[1];os.path.lexists(p) and os.unlink(p);"
                   "os.close(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644))")  # fmt: skip
        proc = docker("exec", "-u", RUNNER, self.holder, PYTHON, "-I", "-c", program, path, check=False)
        if proc.returncode != 0:
            raise InstrumentFailure(f"could not create the empty key log {path}: {proc.stderr.strip()[-300:]}")

    def _start_capture(self, label: str = "legacy") -> None:
        """Start the packet capture ``label`` and wait until tcpdump says it is listening.

        One capture container exists at a time (``self.capture`` is its name in every case); its kernel buffer
        (``limits.capture_buffer_kib``) and its memory limit are those of that one capture.
        """
        if self._capture is not None:
            raise HarnessError(f"capture {self._capture['label']} is still running")
        cap_bytes = self.build_pcap_cap if label == "build" else self.pcap_cap
        name = CAPTURE_FILES[label]
        args = [
            "--pids-limit", "16", "--memory", f"{self.capture_memory_mb}m", "--memory-swap", f"{self.capture_memory_mb}m",
            "--ulimit", f"fsize={cap_bytes}:{cap_bytes}", "--log-opt", "max-size=1m", "--log-opt", "max-file=1",
            "-v", f"{self.trace_dir / 'k'}:/trace/k", "--entrypoint", "/usr/bin/tcpdump",
        ]  # fmt: skip
        # -Z: drop to aibom-cap after opening the interface, before opening the output file; -p: no promiscuous mode
        # (no NET_ADMIN); -B: kernel buffer in KiB; output is block-buffered and flushed on SIGTERM when it is stopped.
        command = ["-Z", "aibom-cap", "-p", "-B", str(self.capture_buffer_kib), "-n", "-s", "0", "-i", "eth0", "-w", f"/trace/k/{name}"]
        if self.scenario_addr:
            command += [f"ip and host {self.scenario_addr}"]
        # NET_RAW to open the interface, SETUID/SETGID to leave root (tcpdump -Z): the running process has neither.
        snapshot = self._create_container(self.capture, "capture", args, command, user=ROOT, cap_add=["NET_RAW", "SETGID", "SETUID"],
                                          network=f"container:{self.holder}")  # fmt: skip
        docker("start", self.capture)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if "listening on" in docker("logs", self.capture, check=False).stderr:
                self._capture = {
                    "label": label, "file": f"trace/k/{name}", "pcap_cap_bytes": cap_bytes,
                    "container": {"name": self.capture, "id": snapshot["id"], "image": snapshot["image"]},
                    "started_utc": utc_now(), "observer_started_utc": self.sidecar_clock(), "listening": True,
                    "buffer_kib": self.capture_buffer_kib, "memory_limit_mb": self.capture_memory_mb,
                }  # fmt: skip
                self._note("capture_started", label=label, pcap_cap=cap_bytes, buffer_kib=self.capture_buffer_kib, memory_mb=self.capture_memory_mb)
                return
            if not self._running(self.capture):
                break
            time.sleep(0.2)
        raise InstrumentFailure(f"capture sidecar ({label}) did not start: " + docker("logs", self.capture, check=False).stderr[-1000:])

    def start_capture(self, label: str) -> None:
        """Per-phase layout: start ``build`` or ``run`` capture. Returns once tcpdump reports that it is listening."""
        if self.capture_layout != "per_phase" or label not in ("build", "run"):
            raise HarnessError(f"capture {label!r} does not exist in the {self.capture_layout} layout")
        self._start_capture(label)

    def _drain_capture(self, quiet_s: float = 1.5, max_s: float = 120.0) -> float:
        """Let tcpdump finish reading its kernel buffer before it is stopped. Returns the seconds waited.

        Writing the pcap to the host is slower than a fast download, so at the end of a phase tcpdump can still be
        working through a backlog in its buffer; on SIGTERM it leaves the loop and whatever it has not read is lost
        (it shows as "received by filter" minus "captured"). Nothing is sending any more at this point, so the file
        stops growing once the backlog is written: wait until its size has been still for ``quiet_s``.
        """
        pcap = self.run_dir / (self._capture["file"] if self._capture else f"trace/k/{CAPTURE_FILES['legacy']}")
        started = last_change = time.monotonic()
        size = pcap.stat().st_size if pcap.exists() else 0
        while time.monotonic() - last_change < quiet_s and time.monotonic() - started < max_s:
            time.sleep(0.25)
            now_size = pcap.stat().st_size if pcap.exists() else 0
            if now_size != size:
                size, last_change = now_size, time.monotonic()
        return round(time.monotonic() - started, 2)

    def _stop_capture(self, reason: str) -> dict[str, Any] | None:
        """Drain and stop the running capture, read its counters and its file; returns its record (None: none ran).

        Legacy layout: the flat ``capture_stats`` of before. Per-phase layout (A13 rule 7): the record of this
        capture, with start and stop times on the host's and on the observer's clock, first and last packet time,
        cap, bytes, packet counters, stop reason and container identity; the container is removed, so that the
        next capture is the only one.
        """
        cap = self._capture
        if cap is None:
            if self.capture_layout == "legacy":
                self._record_capture_size()
            return None
        died = not self._running(self.capture)  # tcpdump is expected to run until it is told to stop
        stats: dict[str, Any] = {"drain_wait_s": self._drain_capture()}
        docker("stop", "--time", "20", self.capture, check=not died)
        log = docker("logs", self.capture).stderr
        log_name = "capture.log" if cap["label"] == "legacy" else f"capture-{cap['label']}.log"
        (self.run_dir / "logs" / log_name).write_text(log, encoding="utf-8")
        for key, pattern in (("captured", r"(\d+) packets captured"), ("received", r"(\d+) packets received by filter"),
                             ("dropped_by_kernel", r"(\d+) packets dropped by kernel")):  # fmt: skip
            found = re.findall(pattern, log)  # the last report is the final one: SIGUSR1 reports (quiescence) come before it
            stats[key] = int(found[-1]) if found else None
        self._capture = None
        if cap["label"] == "legacy":
            self.capture_stats.update(stats)
            self._record_capture_size()
            return self.capture_stats
        pcap = self.run_dir / cap["file"]
        proof = self.boundary.get(f"before_{cap['label']}_capture_stop")
        capture_final_state(stats, pcap, cap["pcap_cap_bytes"], proof=proof)
        # The pipeline reads these keys by name (reached_cap, dropped_by_kernel, unprocessed_at_stop, stop_reason,
        # pcap_bytes, pcap_cap_bytes; captured, received): they are always present. A counter tcpdump did not print
        # is null, never a guess; the capture is then an instrument failure (capture_statistics_missing).
        stats.setdefault("unprocessed_at_stop", None)
        stats.setdefault("unprocessed_post_quiescence", None)
        observer_now = self.sidecar_clock() if self._running(self.sidecar) else None
        record = {**cap, **stats, "stopped_utc": utc_now(), "observer_stopped_utc": observer_now, "stop_reason": "died" if died else reason,
                  "log": f"logs/{log_name}", "phase": cap.get("phase"), **pcap_packet_times(pcap)}  # fmt: skip
        record.pop("label")
        problems = []  # A13 rule 9: what stays an instrument failure for either capture's file and statistics
        if died:
            problems.append("capture_died")
        if record["pcap_bytes"] == 0:
            problems.append("capture_missing")
        elif not record["valid_header"] or (record["truncated_tail"] and not record["reached_cap"]):
            problems.append("capture_corrupt")
        if None in (stats["captured"], stats["received"], stats["dropped_by_kernel"]):
            problems.append("capture_statistics_missing")
        record["problems"] = problems
        record["loss_states"] = [state for state, hit in (("reached_cap", record["reached_cap"]),
                                                          ("kernel_drop", (stats["dropped_by_kernel"] or 0) > 0),
                                                          ("capture_unprocessed", (stats.get("unprocessed_at_stop") or 0) > 0)) if hit]  # fmt: skip
        docker("rm", "--force", "--volumes", self.capture, check=False)
        record["container"]["removed"] = docker("inspect", self.capture, check=False).returncode != 0
        self.capture_stats[cap["label"]] = record
        self._note("capture_stopped", label=cap["label"], reason=record["stop_reason"], pcap_bytes=record["pcap_bytes"])
        return record

    def set_capture_phase(self, label: str, phase: PhaseResult) -> None:
        """Record the phase interval a per-phase capture belongs to (A13 rule 7)."""
        interval = {"name": phase.name, "started_utc": phase.started_utc, "ended_utc": phase.ended_utc}
        if self._capture is not None and self._capture["label"] == label:
            self._capture["phase"] = interval
        elif isinstance(self.capture_stats.get(label), dict):
            self.capture_stats[label]["phase"] = interval

    def sidecar_sockets(self) -> list[str] | None:
        """Every TCP socket of the sidecar that is neither listening nor in TIME-WAIT, or None if that cannot be read.

        Both directions and every process: the proxy's or the SNI gate's connections with the scenario, their
        connections upstream, the resolver's. Every connection of the scenario's namespace ends in a socket of the
        sidecar (nothing is forwarded), and so does every upstream connection made on its behalf. TIME-WAIT sockets
        are closed connections the kernel remembers for a minute; they carry no data.
        """
        proc = docker("exec", "-u", "10013", self.sidecar, "ss", "-H", "-t", "-n", "-a", check=False)
        if proc.returncode != 0:
            return None
        return [" ".join(line.split()) for line in proc.stdout.splitlines() if line.split() and line.split()[0] not in ("LISTEN", "TIME-WAIT")]

    def sidecar_connections(self) -> list[str] | None:
        """The sockets of ``sidecar_sockets`` whose peer is the scenario's address."""
        found = self.sidecar_sockets()
        peer = self.scenario_addr + ":"
        return None if found is None else [line for line in found if any(token.startswith(peer) for token in line.split()[1:])]

    def interface_counters(self) -> dict[str, int] | None:
        """Packets and bytes through ``eth0`` of the scenario's network namespace (the interface the capture reads),
        from the kernel's counters, read in the holder; None if they cannot be read."""
        program = ("import json;b='/sys/class/net/eth0/statistics/';"
                   "print(json.dumps({k:int(open(b+k).read()) for k in ('rx_packets','tx_packets','rx_bytes','tx_bytes')}))")  # fmt: skip
        proc = docker("exec", "-u", RUNNER, self.holder, PYTHON, "-I", "-c", program, check=False)
        try:
            return json.loads(proc.stdout) if proc.returncode == 0 else None
        except ValueError:
            return None

    def capture_counters(self) -> tuple[int | None, int | None]:
        """Packets the running capture has captured and received by its filter so far: tcpdump reports on SIGUSR1."""
        if self._capture is None:
            return None, None
        before = docker("logs", self.capture, check=False).stderr.count("received by filter")
        if docker("kill", "--signal", "USR1", self.capture, check=False).returncode != 0:
            return None, None
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            log = docker("logs", self.capture, check=False).stderr
            if log.count("received by filter") > before:
                lines = [line for line in log.splitlines() if "received by filter" in line]
                if lines:
                    last_line = lines[-1]
                    m_cap = re.search(r"(\d+)\s+packets captured", last_line)
                    m_rec = re.search(r"(\d+)\s+packets received by filter", last_line)
                    if m_cap and m_rec:
                        return int(m_cap.group(1)), int(m_rec.group(1))
                    all_rec = re.findall(r"(\d+)\s+packets received by filter", log)
                    all_cap = re.findall(r"(\d+)\s+packets captured", log)
                    rec = int(all_rec[-1]) if all_rec else None
                    cap = int(all_cap[-1]) if all_cap else None
                    return cap, rec
            time.sleep(0.1)
        return None, None

    def capture_counter(self) -> int | None:
        """Packets the running capture has received by its filter so far: tcpdump reports it on SIGUSR1 and goes on."""
        return self.capture_counters()[1]

    def quiescence(self, moment: str) -> dict[str, Any]:
        """Proof that nothing moves (A13 rule 7, third addendum): over ``QUIET_S``, no TCP socket in the sidecar other
        than listening or TIME-WAIT at the start and at the end, the scenario interface's packet counters unchanged,
        and, while a capture runs, its own packet counter unchanged. Repeated until it holds or ``BOUNDARY_WAIT_S``
        is used up; on timeout, or if anything cannot be read, the proof has failed and the run goes on."""
        started = time.monotonic()
        attempts: list[dict[str, Any]] = []
        quiet = False
        while True:
            first_cap, first_rec = self.capture_counters()
            first = {"sockets": self.sidecar_sockets(), "interface": self.interface_counters(), "capture": first_rec, "captured": first_cap}
            time.sleep(QUIET_S)
            last_cap, last_rec = self.capture_counters()
            last = {"sockets": self.sidecar_sockets(), "interface": self.interface_counters(), "capture": last_rec, "captured": last_cap}
            capture_ok = self._capture is None or (first["capture"] is not None and first["capture"] == last["capture"])
            quiet = (first["sockets"] == [] and last["sockets"] == [] and first["interface"] is not None
                     and first["interface"] == last["interface"] and capture_ok)  # fmt: skip
            attempts.append({"utc": utc_now(), "quiet": quiet,
                             "sockets": [(first["sockets"] or [])[:10], (last["sockets"] or [])[:10]] if None not in (first["sockets"], last["sockets"]) else None,
                             "interface": [first["interface"], last["interface"]],
                             "capture_received": [first["capture"], last["capture"]],
                             "capture_captured": [first["captured"], last["captured"]]})  # fmt: skip
            if quiet or time.monotonic() - started >= BOUNDARY_WAIT_S or not self._running(self.sidecar):
                break
        return {"moment": moment, "quiescent": quiet, "quiet_interval_s": QUIET_S, "wait_limit_s": BOUNDARY_WAIT_S,
                "waited_s": round(time.monotonic() - started, 2), "attempts": attempts[-10:], "attempt_count": len(attempts),
                "method": "TCP sockets of the sidecar other than LISTEN and TIME-WAIT (ss -tna), packet counters of the scenario's eth0, "
                          "the running capture's received-by-filter counter (tcpdump on SIGUSR1)"}  # fmt: skip

    def capture_boundary(self, build: PhaseResult) -> dict[str, Any]:
        """End of the build capture (A13 rule 7): the build container is confirmed gone, the quiescence proof is
        attempted, then the capture is drained and stopped whatever the proof's result."""
        self.set_capture_phase("build", build)
        self.boundary["build_container_removed"] = build.removed
        proof = self.boundary["before_build_capture_stop"] = self.quiescence("before_build_capture_stop")
        record = self._stop_capture("boundary")
        self.boundary["build_capture_stopped_alive"] = bool(record and record["stop_reason"] == "boundary")
        self.boundary["build_quiescent"] = proof["quiescent"]
        return proof

    def start_run_capture(self) -> dict[str, Any]:
        """Start of the run capture, in every per-phase run: the quiescence proof first, then the capture, which
        returns once tcpdump is listening. ``boundary_clean`` is true only if every proof of the run held."""
        proof = self.boundary["before_run_capture_start"] = self.quiescence("before_run_capture_start")
        build_ok = self.capture_stats["build"] is None or bool(
            self.boundary["build_container_removed"] and self.boundary.get("build_quiescent") and self.boundary.get("build_capture_stopped_alive"))
        self.capture_stats["boundary_clean"] = bool(build_ok and proof["quiescent"])
        self.start_capture("run")
        return proof

    def stop_run_capture(self) -> dict[str, Any] | None:
        """Drain and stop the run capture as soon as the scenario container has exited, before any later helper."""
        if self._capture is None or self._capture["label"] != "run":
            return None
        self.boundary["before_run_capture_stop"] = self.quiescence("before_run_capture_stop")
        return self._stop_capture("scenario_exited")

    # ---- phases

    def _record_capture_size(self) -> None:
        """Legacy layout: final state of the capture file, read after the drain and the stop.

        reached_cap: the file stopped growing at its cap, so Layer K is incomplete from that point on; the run is
        censored with censor_reason capture_limit whenever that happened, also during the drain after the last
        phase (``finalize_outcome``). dropped_by_kernel: packets lost before they reached the file (instrument
        failure capture_dropped). Two different ways of being incomplete.
        """
        capture_final_state(self.capture_stats, self.trace_dir / "k" / CAPTURE_FILES["legacy"], self.pcap_cap)
        self.capture_stats.update({"buffer_kib": self.capture_buffer_kib, "memory_limit_mb": self.capture_memory_mb})

    def _running(self, *names: str) -> bool:
        proc = docker("inspect", "--format", "{{.State.Running}}", *names, check=False)
        return proc.returncode == 0 and proc.stdout.split() == ["true"] * len(names)

    def observer_problem(self) -> str | None:
        """The sidecar must be alive; a running capture must be alive, and the scenario's capture must have room.

        The capture file cannot grow past its cap (RLIMIT_FSIZE on the capture container). tcpdump survives the
        failed writes and goes on counting packets it no longer records, so the cap is detected by size: a capture
        at its cap is a censoring event, not a crash. The build capture is the exception (A13 rule 9): its cap is
        an expected loss state, recorded when it stops, and does not stop the build. Between two captures of the
        per-phase layout none is running and none is expected.
        """
        if not self._running(self.sidecar):
            return "sidecar_stopped"
        cap = self._capture
        if cap is None:
            return None
        pcap = self.run_dir / cap["file"]
        if cap["label"] != "build" and pcap.exists() and pcap.stat().st_size >= cap["pcap_cap_bytes"] - 65536:
            return "capture_limit"
        if not self._running(self.capture):
            return "capture_stopped"
        return None

    def observer_epoch(self) -> float | None:
        """Seconds since the epoch on the sidecar's clock, or None if it cannot be read. Never a guess."""
        proc = docker("exec", "-u", "10013", self.sidecar, "python3", "-c", "import time; print(repr(time.time()))", check=False, timeout=30)
        try:
            return float(proc.stdout.strip()) if proc.returncode == 0 else None
        except ValueError:
            return None

    def observer_read(self) -> tuple[float | None, list[dict[str, Any]], tuple[float, float] | None]:
        """One usable reading of the sidecar's clock: answered within ``OBSERVER_READ_BOUND_S``, at most
        ``OBSERVER_READ_ATTEMPTS`` tries. Returns (epoch or None, every attempt with its latency, host times
        around the attempt that was used)."""
        attempts: list[dict[str, Any]] = []
        for _ in range(OBSERVER_READ_ATTEMPTS):
            before = time.time()
            epoch = self.observer_epoch()
            after = time.time()
            usable = epoch is not None and after - before <= OBSERVER_READ_BOUND_S
            attempts.append({"latency_s": round(after - before, 6), "answered": epoch is not None, "usable": usable})
            if usable:
                return epoch, attempts, (before, after)
        return None, attempts, None

    def _observer_window(self, phase: str, started: float | None, ended: float | None) -> tuple[str | None, str | None]:
        """Both readings or neither: a window with one side on another clock would be a guess. A failed read is noted;
        for ``build`` and ``run`` of a per-phase run the outcome is decided in ``finalize_outcome``."""
        if started is not None and ended is not None:
            iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="microseconds")  # noqa: E731
            return iso(started), iso(ended)
        self.clock["notes"].append(f"phase {phase}: no usable reading of the sidecar's clock; its window is on the host's clock only")
        return None, None

    def observer_now(self) -> str | None:
        """The sidecar's clock as an ISO 8601 time with offset, or None without a usable reading."""
        epoch, _, _ = self.observer_read()
        return None if epoch is None else datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="microseconds")

    def measure_clock_skew(self) -> None:
        """Once per run, at bring-up: host clock minus sidecar clock, and how long the read took.

        The host's time is taken before and after the read and their middle is compared with the sidecar's answer;
        the true difference lies within half the latency of the recorded one.
        """
        epoch, attempts, around = self.observer_read()
        self.clock.update({"read_attempts": attempts, "read_latency_s": attempts[-1]["latency_s"], "measured_utc": utc_now(),
                           "read_bound_s": OBSERVER_READ_BOUND_S})  # fmt: skip
        if epoch is None or around is None:
            self.clock["notes"].append("the sidecar's clock could not be read at bring-up")
        else:
            self.clock["host_minus_observer_clock_s"] = round((around[0] + around[1]) / 2 - epoch, 6)

    def sidecar_clock(self) -> str:
        """The sidecar's own UTC clock (the Docker VM's), to cut its logs at phase boundaries without clock skew."""
        out = docker("exec", self.sidecar, "python3", "-c",
                     "from datetime import datetime, timezone; print(datetime.now(timezone.utc).isoformat(timespec='microseconds'))").stdout  # fmt: skip
        return out.strip()

    def budget_check(self) -> dict[str, Any] | None:
        """Has the download budget been hit? By the packet filter's byte counter, or by the proxy's own accounting."""
        if self.budget_exceeded is not None:
            return self.budget_exceeded
        marker = docker("exec", self.sidecar, "cat", "/run/aibom/nft/budget_exceeded", check=False)
        if marker.returncode == 0 and marker.stdout.strip():
            self.budget_exceeded = {"source": "packet_filter", **json.loads(marker.stdout)}
            return self.budget_exceeded
        censored = self.trace_dir / "n" / "CENSORED"  # written by the proxy addon when its byte budget is passed
        if censored.exists() and censored.stat().st_size:
            data = json.loads(censored.read_text(encoding="utf-8").splitlines()[0])
            self.budget_exceeded = {"source": "proxy", "exceeded_utc": data.get("censored_at_utc"), "censor_reason": data.get("censor_reason")}
            return self.budget_exceeded
        return None

    def _censor_reason(self) -> str | None:
        return self.observer_problem() or ("download_budget" if self.budget_check() else None)

    def strace_prefix(self, output: str = "strace.raw") -> list[str]:
        """The tracer's command line. One traced phase per output name: strace names its files <output>.<pid>, and
        pids start again in every container."""
        if self.strace_argv is None:
            raise HarnessError("preflight() has not run")
        if not re.fullmatch(r"[a-z][a-z0-9.-]{0,30}", output) or output in self._strace_outputs:
            raise HarnessError(f"strace output name {output!r} is invalid or already used in this run")
        self._strace_outputs.add(output)
        return [*self.strace_argv, "-o", f"/trace/p/{output}", "-u", "runner", "--"]

    def _launch(self, launcher: str | None, argv: list[str], env: dict[str, str], timeout_s: float,
                strace_output: str = "strace.raw") -> tuple[list[str], list[str]]:  # fmt: skip
        """(command line inside the container, ``-e`` arguments for docker).

        With a launcher, PID 1 is ``timeout`` running as root: the observed code can neither signal nor outlive it,
        so the time limit holds even if this harness process is stopped. The variables reach the unprivileged
        child through ``env -i`` and nothing else does; the tracer keeps the image's environment only.
        """
        if not argv[0].startswith("/"):
            raise HarnessError(f"commands are started by absolute path: {argv[0]!r}")
        if launcher in (None, "reader"):
            return argv, [arg for k, v in env.items() for arg in ("-e", f"{k}={v}")]
        hard = ["/usr/bin/timeout", "--signal=TERM", "--kill-after=5", str(int(timeout_s))]
        child = ["/usr/bin/env", "-i", *[f"{k}={v}" for k, v in env.items()], *argv]
        if launcher == "plain":
            # `timeout` signals its own child. Root without CAP_KILL cannot signal a process of another uid, so the
            # child of `timeout` is a root shell that runs setpriv in the foreground and waits: the shell dies at the
            # limit, `timeout` (PID 1) exits, and the kernel ends everything else in the container with it.
            keeper = ["/bin/sh", "-c", '"$@"; exit $?', "aibom-keeper"]
            drop = ["/usr/bin/setpriv", f"--reuid={RUNNER_UID}", f"--regid={RUNNER_UID}", "--clear-groups", "--inh-caps=-all"]
            return [*hard, *keeper, *drop, *child], []
        if launcher == "strace":
            return [*hard, *self.strace_prefix(strace_output), *child], []
        if launcher == "root":
            return [*hard, *argv], []
        raise HarnessError(f"unknown launcher: {launcher!r}")

    def phase_image_key(self, name: str) -> str:
        if name in SAMPLED_PHASES and self.system_packages:
            return "scenario_l1"
        return "scenario_amd64" if self.platform and name in SAMPLED_PHASES else "scenario"

    def run_phase(
        self,
        name: str,
        argv: list[str],
        env: dict[str, str],
        timeout_s: float,
        *,
        mounts: dict[str, bool],
        launcher: str | None = None,
        tools: bool = False,
        bootstrap: bool = False,
        network: bool = True,
        workdir: str = "/",
        watch: bool = True,
        on_started: Callable[[str], None] | None = None,
        strace_output: str = "strace.raw",
        memory_total_mb: float | None = None,
    ) -> PhaseResult:
        """Run ``argv`` in a fresh, verified container; kill it at the time limit; check the observers afterwards.

        The container's memory limit is calculated from the free space, measured now, of the stores it mounts
        writable (``phase_memory_limit``, SCHEMA.md A13); ``memory_total_mb`` replaces it (scenario phase only).
        """
        container = require_prefixed(f"aibom-phase-{name}-{self.run_id}")
        if self.platform and launcher == "strace":
            raise Refused("Layer P cannot run under platform retry")
        command, env_args = self._launch(launcher, argv, env, timeout_s, strace_output)
        tmp_store = PHASE_TMP[name] if name in SAMPLED_PHASES else None  # A14 addendum: /tmp is a store of its own
        writable = [target for target, readonly in mounts.items() if not readonly] + ([tmp_store] if tmp_store else [])
        space = self.store_space(writable)
        memory_limit, memory_components = phase_memory_limit(self.limits, space, memory_total_mb, fresh_tmp=tmp_store is None)
        args = [
            *self._limits_args(0, int(self.limits["pids"]), float(self.limits["cpus"]), memory_bytes=memory_limit, tmp_store=tmp_store),
            *self._mount_args(mounts, tools=tools, bootstrap=bootstrap, network=network), "--workdir", workdir, *env_args,
            "--entrypoint", command[0],
        ]  # fmt: skip
        snapshot = self._create_container(
            container, self.phase_image_key(name), args, command[1:], user=RUNNER if launcher is None else ROOT,
            cap_add=LAUNCHER_CAPS[launcher], network=f"container:{self.holder}" if network else "none",
        )  # fmt: skip
        out_path, err_path = self.run_dir / "logs" / f"{name}.stdout", self.run_dir / "logs" / f"{name}.stderr"
        start_epoch, start_attempts, _ = self.observer_read()  # before the container starts: the window is never the narrower one
        # A14: the stores the untrusted code can fill are watched while it runs (build and scenario phases)
        sampler = StoreSampler(self, writable, timeout_s + 90) if name in SAMPLED_PHASES and writable else None
        if sampler is not None:
            sampler.start()
            if not sampler.wait_first():  # the phase starts only once the stores are under watch
                sampler.stop()
                docker("rm", "--force", "--volumes", container, check=False)
                raise InstrumentFailure(f"phase {name}: the store sampler gave no first reading: {sampler.problem}")
        started_utc, t0 = utc_now(), time.monotonic()
        proc = subprocess.Popen(["docker", "start", "-a", container], env=client_env(), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # fmt: skip
        copies = [_CappedCopy(proc.stderr, err_path, PHASE_LOG_CAP), _CappedCopy(proc.stdout, out_path, PHASE_LOG_CAP)]
        for c in copies:
            c.start()
        killed = killed_utc = None
        next_check = t0 + POLL_S
        hook_done = on_started is None
        previous = time.monotonic()
        try:
            while proc.poll() is None:
                time.sleep(0.1)
                now = time.monotonic()
                if sampler is not None and now - previous > 1.0:
                    # this process itself was not running (suspended): the sampler's lines wait in the pipe, so its
                    # silence is ours, not its own; the samples' own times still show any real gap
                    sampler.last_seen = now
                previous = now
                if not hook_done and now - t0 > 1.0:
                    hook_done = True
                    on_started(container)
                if now - t0 > timeout_s + 30:  # second limit; the first is the in-container timeout
                    killed = "wall_clock"
                elif sampler is not None and sampler.hit is not None:
                    killed = "store_limit"
                elif sampler is not None and sampler.check() is not None:
                    killed = "store_sampler_failed"  # coverage lost while the phase runs
                elif watch and now >= next_check:
                    next_check = now + POLL_S
                    killed = self._censor_reason()
                if killed:
                    killed_utc = sampler.hit["utc"] if killed == "store_limit" else utc_now()  # the sample's time, the VM's clock
                    docker("kill", container, check=False)
                    proc.wait(timeout=60)
        finally:
            if proc.poll() is None:  # the harness itself is being interrupted
                docker("kill", container, check=False)
                proc.wait(timeout=60)
            for c in copies:
                c.join(timeout=30)
            if sampler is not None:
                sampler.stop()
        duration = round(time.monotonic() - t0, 3)
        ended_utc = utc_now()
        end_epoch, end_attempts, _ = self.observer_read()  # after the container has exited or been killed
        observer_started, observer_ended = self._observer_window(name, start_epoch, end_epoch)
        # a store that filled up shows here: the failing command saw ENOSPC. For a sampled phase this reading is its last
        # sample, so a fill that is still there when the phase ends is found even if it was shorter than the interval;
        # a reading over a soft limit without a time on the VM's clock would be an exhaustion without a censoring
        # instant, so it is an instrument failure instead (A14 addendum).
        after = self.final_reading(sampler, writable) if sampler is not None else self.store_space(writable)
        if tmp_store:  # emptied when the phase ends, like a container's own /tmp: no two /tmp ever hold data at once
            self.clear_store(tmp_store)
        exhausted = [{"store": t, "what": what} for t, v in after.items()
                     for what, left in (("bytes", v["free_bytes"]), ("inodes", v["free_inodes"])) if left == 0]  # fmt: skip
        state = docker("inspect", "--format", "{{.State.ExitCode}} {{.State.OOMKilled}}", container, check=False).stdout.split()
        exit_code = int(state[0]) if state else proc.returncode
        docker("rm", "--force", "--volumes", container, check=False)
        removed = docker("inspect", container, check=False).returncode != 0  # confirmed, not assumed (A13 rule 7)
        if killed is None and sampler is not None and sampler.hit is not None:  # filled after the last look, or just before the end
            killed, killed_utc = "store_limit", sampler.hit["utc"]
        if killed is None and sampler is not None and sampler.problem is not None:
            killed, killed_utc = "store_sampler_failed", utc_now()
        if killed is None:
            if len(state) > 1 and state[1] == "true":
                killed, killed_utc = "oom", utc_now()
            elif launcher in ("plain", "strace", "root") and exit_code in (124, 137) and duration >= timeout_s:
                killed, killed_utc = "wall_clock", utc_now()  # the in-container timeout fired
            elif watch:  # synchronous check: an observer that died after the last poll must not go unnoticed
                killed = self._censor_reason()
                killed_utc = utc_now() if killed else None
        result = PhaseResult(
            name=name, exit_code=exit_code, killed=killed, killed_utc=killed_utc,
            started_utc=started_utc, ended_utc=ended_utc, duration_s=duration,
            observer_started_utc=observer_started, observer_ended_utc=observer_ended,
            observer_reads={"start": start_attempts, "end": end_attempts}, stores_after=after, stores_exhausted=exhausted,
            stdout=str(out_path.relative_to(self.run_dir)), stderr=str(err_path.relative_to(self.run_dir)),
            stdout_truncated=copies[1].truncated, stderr_truncated=copies[0].truncated,
            launcher=launcher, env=dict(env), argv=list(argv), container=snapshot, removed=removed,
            memory_limit_bytes=memory_limit, memory_limit_components=memory_components,
            stores_min_free=sampler.record() if sampler is not None else {},
            store_limit=sampler.hit if sampler is not None and killed == "store_limit" else None,
        )  # fmt: skip
        self.phases.append(result)
        return result

    def read_log(self, result: PhaseResult, stream: str = "stdout") -> str:
        return (self.run_dir / getattr(result, stream)).read_text(encoding="utf-8", errors="replace")

    def preflight(self) -> dict[str, Any]:
        """The production arrangement must work here: a root tracer, an unprivileged tracee, a private trace directory.

        Fixes ``self.strace_argv``: the registered syscall names that the installed strace accepts.
        """
        if self.platform:
            return self._preflight_without_p()
        result = self.run_phase("preflight", ["/bin/sh", "/opt/aibom/tools/preflight.sh", ",".join(STRACE_SYSCALLS), *STRACE_BASE],
                                env={}, timeout_s=60, mounts=M_SCENARIO, launcher="root", tools=True)  # fmt: skip
        report: dict[str, Any] = {"ok": False, "exit_code": result.exit_code}
        for line in self.read_log(result).splitlines():
            key, _, value = line.partition("=")
            if key and value is not None and re.fullmatch(r"[a-z_]+", key):
                report[key] = value
        accepted = [n for n in report.get("trace_syscalls", "").split(",") if n]
        zero = lambda key: re.fullmatch(r"0+", report.get(key, "x")) is not None  # noqa: E731
        report["ok"] = (
            result.ok and report.get("execve_seen") == "yes" and STRACE_REQUIRED <= set(accepted)
            and report.get("uid") == str(RUNNER_UID) and zero("cap_eff") and zero("cap_prm")
            and report.get("no_new_privs") == "1" and report.get("seccomp") == "2"
            and report.get("tracep_access") == "denied" and report.get("signal_tracer") == "denied"
            and report.get("tracep_dir") == "0:0:700" and report.get("trace_file_owner") == "0" and report.get("tracer_uid") == "0"
            and report.get("fd_annotation") == "yes"
        )  # fmt: skip
        if not report["ok"]:
            raise InstrumentFailure(f"preflight failed: {report} {self.read_log(result, 'stderr')[-500:]}")
        self.strace_argv = [*STRACE_BASE, "-e", "trace=" + ",".join(accepted)]
        report["strace_argv"] = self.strace_argv
        return report

    def _preflight_without_p(self) -> dict[str, Any]:
        """Keep the security checks; only tracer and ptrace checks require P."""
        result = self.run_phase("preflight", ["/bin/sh", "/opt/aibom/tools/preflight_tracee.sh", "no-p"],
                                env={}, timeout_s=60, mounts=M_SCENARIO, launcher="plain", tools=True)
        report: dict[str, Any] = {"ok": False, "exit_code": result.exit_code,
                                  "layer_p_checks": {"status": "skipped", "reason": "Layer P is absent",
                                                     "checks": ["strace_syscalls", "execve_seen", "fd_annotation",
                                                                "tracer_uid", "tracer_cap_eff", "trace_file_owner", "ptrace_scope",
                                                                "strace_version", "trace_rejected",
                                                                "signal_tracer"]}}
        for line in self.read_log(result).splitlines():
            key, _, value = line.partition("=")
            if re.fullmatch(r"[a-z_]+", key):
                report[key] = value
        report["ok"] = (result.ok and report.get("uid") == str(RUNNER_UID)
                        and all(re.fullmatch(r"0+", report.get(k, "x")) for k in ("cap_eff", "cap_prm"))
                        and report.get("no_new_privs") == "1" and report.get("seccomp") == "2"
                        and report.get("tracep_access") == "denied" and report.get("tracep_dir") == "0:0:700")
        if not report["ok"]:
            raise InstrumentFailure(f"preflight failed: {report} {self.read_log(result, 'stderr')[-500:]}")
        return report

    def install_bootstrap(self) -> list[dict[str, str]]:
        """The one integration point with the Layer H package: its ``install_into`` for every site-packages directory."""
        result = self.run_phase("install-bootstrap", [PYTHON, "-I", "/opt/aibom/tools/install_bootstrap.py"], {}, 300,
                                mounts={"/work/env": False, "/work/repo": False}, tools=True, bootstrap=True, network=False, watch=False)  # fmt: skip
        if not result.ok:
            raise InstrumentFailure(f"bootstrap installation failed: {self.read_log(result, 'stderr')[-800:]}")
        return json.loads(self.read_log(result))

    # ---- observation helpers used at teardown and by the escape tests

    def pktfilter_state(self) -> dict[str, Any]:
        """Counters and blocked-destination sets of the sidecar's packet filter."""
        raw = json.loads(docker("exec", "-u", "0", self.sidecar, "nft", "-j", "list", "table", "inet", "aibom").stdout)
        state: dict[str, Any] = {"counters": {}, "blocked": [], "allowed4": []}
        for obj in raw["nftables"]:
            if "counter" in obj:
                state["counters"][obj["counter"]["name"]] = {"packets": obj["counter"]["packets"], "bytes": obj["counter"]["bytes"]}
            elif "set" in obj:
                name, elems = obj["set"]["name"], obj["set"].get("elem", [])
                for elem in elems:
                    inner = elem["elem"] if isinstance(elem, dict) and "elem" in elem else {}
                    val = inner.get("val", elem)
                    if name == "allowed4":
                        state["allowed4"].append({"ip": val, "timeout": inner.get("timeout"), "expires": inner.get("expires")})
                    elif name.startswith("blocked_"):
                        parts = val["concat"] if isinstance(val, dict) else [val]
                        state["blocked"].append({
                            "chain": name.removeprefix("blocked_"), "ip": parts[0], "proto": parts[1] if len(parts) > 1 else None,
                            "port": parts[2] if len(parts) > 2 else None, "packets": inner.get("counter", {}).get("packets"),
                        })  # fmt: skip
        return state

    # ---- teardown

    def _export_volume(self, label: str, target: str, as_root: bool, allowed_top: set[str] | None, dest: Path,
                       only: Any = None) -> dict[str, Any]:  # fmt: skip
        """Stream the regular files of one trace volume into the run directory, under hard caps.

        ``only`` (tool runs): the declared outputs, relative path to byte cap or dir output spec; nothing else is written.
        The stream is consumed as it arrives (no intermediate copy on the host). Sizes are enforced here on the
        bytes actually written, whatever the sending side announced: per file and in total never more than the
        volume itself can hold.
        """
        volume, size_mb = self.volumes[target][0], self.volumes[target][1]
        cap = size_mb * 1024 * 1024
        max_files = int(re.search(r"nr_inodes=(\d+)", self.volumes[target][4]).group(1))  # what the volume can hold (A14 headroom included)
        container = require_prefixed(f"aibom-export-{label}-{self.run_id}")
        args = [*self._limits_args(HELPER_MEMORY_MB, 32, 1.0), "-v", f"{volume}:/export:ro", "-v", f"{self.tools_dir}:/opt/aibom/tools:ro",
                "--entrypoint", PYTHON]  # fmt: skip
        self._create_container(container, "scenario", args, ["-I", "/opt/aibom/tools/export_trace.py", "/export", str(cap), str(cap), str(max_files)],
                               user=ROOT if as_root else RUNNER, cap_add=[], network="none")  # fmt: skip
        err_path = self.run_dir / "logs" / f"export-{label}.stderr"
        with open(err_path, "wb") as err:
            proc = subprocess.Popen(["docker", "start", "-a", container], env=client_env(), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=err)  # fmt: skip
            try:
                result = consume_export_stream(proc.stdout, dest, cap, max_files, allowed_top, only)
            finally:
                if proc.poll() is None:
                    docker("kill", container, check=False)
                proc.wait(timeout=60)
                docker("rm", "--force", "--volumes", container, check=False)
        if proc.returncode != 0:
            raise HarnessError(f"trace export ({label}) failed with exit {proc.returncode}: {err_path.read_text(errors='replace')[-500:]}")
        skipped = [ln for ln in err_path.read_text(errors="replace").splitlines() if ln.strip()]
        declared_files, declared_dirs = normalize_declared_outputs(only)
        apply_skipped(result, skipped, declared_files, declared_dirs)
        return result

    def down(self) -> None:
        """Stop capture, stop the sidecar, export the trace volumes, remove every object of this run.

        Interrupts are deferred for the whole teardown and delivered afterwards. Every step is attempted whatever
        the previous one did; removal is verified; failures are reported loudly and raised at the end.
        """
        errors: list[str] = []
        with interrupts_deferred():

            def step(what: str, fn: Callable[[], None]) -> None:
                try:
                    self._teardown_hook(what)
                    fn()
                except BaseException as exc:  # nothing may stop the remaining steps; reported and raised below
                    errors.append(f"{what}: {type(exc).__name__}: {exc}")

            def stop_capture() -> None:
                self._stop_capture("teardown")  # boundary_clean stays false unless every proof was made and held

            def stop_sidecar() -> None:
                if docker("inspect", self.sidecar, check=False).returncode != 0:
                    return
                if self._running(self.sidecar):
                    state = self.pktfilter_state()
                    state["dumped_utc"] = utc_now()
                    (self.trace_dir / "n" / "pktfilter.json").write_text(json.dumps(state, indent=1) + "\n", encoding="utf-8")
                    if self.network == "proxy":  # let mitmdump flush and close its log before the container goes
                        docker("exec", "-u", UID_PROXY, self.sidecar, "sh", "-c", 'kill -TERM "$(cat /run/aibom/mitmdump.pid)"', check=False)
                        deadline = time.monotonic() + 10  # the supervisor exits, and with it the container, once mitmdump has
                        while self._running(self.sidecar) and time.monotonic() < deadline:
                            time.sleep(0.2)
                try:  # the container log is evidence (the proxy's fatal state is announced there): save it, then remove
                    logs = docker("logs", self.sidecar, check=False, timeout=300)
                    if logs.returncode == 0 and (logs.stdout or logs.stderr):
                        self.sidecar_log = save_capped_log(logs.stdout + logs.stderr, self.run_dir / "logs" / "sidecar.log")
                    else:
                        self.sidecar_log = {"collected": False, "error": f"docker logs: exit {logs.returncode}: {logs.stderr.strip()[-300:]}"}
                finally:
                    docker("rm", "--force", "--volumes", self.sidecar)

            def export_tracer() -> None:
                if self._running(self.holder):
                    self.exported["p"] = self._export_volume("p", "/trace/p", True, None, self.trace_dir / "p")

            def export_observed() -> None:
                if self._running(self.holder):
                    self.exported["h_k"] = self._export_volume("hk", "/trace", False, {"h", "k"}, self.trace_dir)

            def remove_all() -> None:
                for attempt in range(3):
                    left = 0
                    for kind, list_args, rm_args in (
                        ("container", ["ps", "-aq"], ["rm", "--force", "--volumes"]),
                        ("volume", ["volume", "ls", "-q"], ["volume", "rm"]),
                        ("network", ["network", "ls", "-q"], ["network", "rm"]),
                    ):
                        for ident in docker(*list_args, "--filter", f"label={LABEL_RUN}={self.run_id}").stdout.split():
                            proc = docker(*rm_args, ident, check=False)
                            if proc.returncode != 0:
                                left += 1
                                if attempt == 2:
                                    errors.append(f"remove {kind} {ident}: {proc.stderr.strip()}")
                    if not left:
                        return
                    time.sleep(1.0)

            def verify_gone() -> None:
                left = leftover_objects(self.run_id)
                if any(left.values()):
                    errors.append(f"objects left behind: {left}")

            def release_lock() -> None:
                if self._lock_fh is not None:
                    self._lock_fh.close()
                    self._lock_fh = None

            step("stop capture", stop_capture)
            step("stop sidecar", stop_sidecar)
            step("export tracer volume", export_tracer)
            step("export observed-code volume", export_observed)
            step("remove objects", remove_all)
            step("verify removal", verify_gone)
            step("remove source snapshot", lambda: shutil.rmtree(self.sandbox_dir / "source") if (self.sandbox_dir / "source").exists() else None)
            step("release image lock", release_lock)
            self._note("down", errors=list(errors))
            if errors:
                print("TEARDOWN FAILED:\n  " + "\n  ".join(errors), file=sys.stderr, flush=True)
        # interrupts that arrived during teardown are delivered here, before the teardown error is raised
        if errors:
            raise TeardownError(errors)

    def __enter__(self) -> "Sandbox":
        try:
            self.up()
        except BaseException:
            try:
                self.down()
            except TeardownError as exc:  # reported loudly by down(); the bring-up error is the one to raise
                print(f"teardown after failed bring-up: {exc}", file=sys.stderr, flush=True)
            raise
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.down()


def leftover_objects(run_id: str | None = None) -> dict[str, list[str]]:
    """Names of sandbox containers, volumes and networks (of one run, or of all runs)."""
    flt = f"label={LABEL_RUN}={run_id}" if run_id else f"label={LABEL_RUN}"
    return {
        "containers": docker("ps", "-a", "--filter", flt, "--format", "{{.Names}}").stdout.split(),
        "volumes": docker("volume", "ls", "--filter", flt, "--format", "{{.Name}}").stdout.split(),
        "networks": docker("network", "ls", "--filter", flt, "--format", "{{.Name}}").stdout.split(),
    }


# --------------------------------------------------------------------------- `run`


def scenario_env(sb: Sandbox, recipe: Recipe, condition: str, run_phase: bool) -> dict[str, str]:
    """The complete environment of the unprivileged child (it is started with ``env -i``)."""
    cfg = CONDITIONS[condition]
    env = sb.base_env(xet_off=cfg["xet"] == "off")
    env.update({var.name: var.value for var in recipe.environment})
    if sb.capture_layout == "per_phase":  # A13 rule 6: one key log per capture
        env["SSLKEYLOGFILE"] = "/trace/k/run.sslkeys.log" if run_phase else "/trace/k/build.sslkeys.log"
    if run_phase and cfg["H"]:
        env.update({
            "AIBOM_TRACE_DIR": "/trace", "AIBOM_RUN_ID": sb.run_id, "AIBOM_REPO_ROOT": "/work/repo",
            "AIBOM_CONDITION": condition, "AIBOM_TRACE_HEADER": "1" if cfg["network"] == "proxy" else "0",
        })  # fmt: skip
    return env


def _utility(sb: Sandbox, name: str, script: str, args: list[str], mounts: dict[str, bool], env: dict[str, str] | None = None,
             network: bool = False, timeout_s: float = 600) -> PhaseResult:  # fmt: skip
    """A trusted helper script of the harness, run as the unprivileged user with no capability."""
    return sb.run_phase(name, [PYTHON, "-I", f"/opt/aibom/tools/{script}", *args], env or {}, timeout_s, mounts=mounts,
                        tools=True, network=network, watch=network)  # fmt: skip


def fetch_source(sb: Sandbox, repository: str, sha: str, timeout_s: float, extra_args: list[str] | None = None,
                 extra_mounts: dict[str, bool] | None = None) -> dict[str, Any]:  # fmt: skip
    """Fetch the exact commit inside the sandbox, through the sidecar, into the bounded /src volume.

    ``extra_args`` and ``extra_mounts`` are used by the security tests only (a hand-made repository on a volume).
    """
    env = {"SSL_CERT_FILE": CA_BUNDLE_IN_CONTAINER}
    if sb.capture_layout == "legacy":  # per phase there is no capture during the fetch, hence no key log either
        env["SSLKEYLOGFILE"] = "/trace/k/sslkeys.log"
    if sb.network == "proxy":
        env.update({name: sb.proxy_url for name in PROXY_VARS})
        env.update({name: NO_PROXY_VALUE for name in NO_PROXY_VARS})
        env["GIT_SSL_CAINFO"] = CA_BUNDLE_IN_CONTAINER
    result = _utility(sb, "fetch", "fetch_repo.py", [*(extra_args or []), repository, sha],
                      {"/src": False, "/trace": False, **(extra_mounts or {})},
                      env=env, network=True, timeout_s=timeout_s)  # fmt: skip
    try:
        report = json.loads(sb.read_log(result).splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        report = {"ok": False, "error": sb.read_log(result, "stderr")[-800:]}
    report["exit_code"], report["killed"] = result.exit_code, result.killed
    return report


def env_snapshot(sb: Sandbox, name: str, roots: list[str]) -> dict[str, Any]:
    """Hashes of the installed environment as it is now: per distribution, per directory of unowned files, whole tree."""
    phase = _utility(sb, name, "snapshot_env.py", roots, {root: True for root in roots})
    try:
        return json.loads(sb.read_log(phase)) if phase.ok else {"error": sb.read_log(phase, "stderr")[-800:]}
    except json.JSONDecodeError as exc:
        return {"error": f"snapshot output is not JSON: {exc}"}


def env_changes(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """What differs between two snapshots: distributions and directories whose hash changed, appeared or went."""
    if "error" in before or "error" in after:
        return {"changed": None, "error": "a snapshot is missing"}
    out: dict[str, Any] = {"changed": before["tree_sha256"] != after["tree_sha256"]}
    for key in ("distributions", "paths"):
        old, new = before[key], after[key]
        digest = (lambda v: v["sha256"]) if key == "distributions" else (lambda v: v)
        out[key] = {
            "modified": sorted(k for k in old.keys() & new.keys() if digest(old[k]) != digest(new[k])),
            "added": sorted(new.keys() - old.keys()), "removed": sorted(old.keys() - new.keys()),
        }  # fmt: skip
    return out


def _censoring(sb: Sandbox, phase: PhaseResult, name: str) -> dict[str, Any]:
    """Censoring record (SCHEMA.md A2). The time is the moment the limit was hit, from the clock of whoever saw it."""
    if phase.killed in (None, "download_budget"):
        at = (sb.budget_exceeded or {}).get("exceeded_utc") or phase.killed_utc
        return {"censored": True, "censored_at_utc": at, "censor_reason": "download_budget", "phase": name}
    if phase.killed == "store_limit" and phase.store_limit:  # A14: the store, and what of it ran out
        return {"censored": True, "censored_at_utc": phase.killed_utc, "censor_reason": "store_limit", "phase": name,
                "store": phase.store_limit["store"], "store_exhausted": phase.store_limit["what"]}  # fmt: skip
    return {"censored": True, "censored_at_utc": phase.killed_utc, "censor_reason": phase.killed, "phase": name}


def _phase_outcome(sb: Sandbox, phase: PhaseResult, name: str, record: dict[str, Any]) -> str | None:
    """Outcome decided by how a build or run phase ended, or None if it ended on its own without a limit being hit."""
    if phase.killed in ("sidecar_stopped", "capture_stopped", "store_sampler_failed"):
        record["instrument_failure_reason"] = phase.killed
        return "instrument_failure"
    if phase.killed == "wall_clock":
        record["censoring"] = _censoring(sb, phase, name)
        return "timeout"
    if phase.killed in ("download_budget", "capture_limit", "store_limit") or sb.budget_check():
        record["censoring"] = _censoring(sb, phase, name)
        return "censored"
    return None


def finalize_outcome(record: dict[str, Any], run_dir: Path, exported: dict[str, Any], capture_stats: dict[str, Any]) -> None:
    """Last word of the harness on ``outcome``, from what is on disk after teardown; sets ``validity``.

    An instrument that lost part of its record invalidates the run, whatever the scenario did: a writer-failure
    marker of Layer H; a fatal state of the proxy (``internal_error``, ``sink_failure``), read from its ``policy_block``
    records and from its announcement in the sidecar's container log; a flow log with an unreadable or cut-off
    record; a sidecar log that could not be collected in a proxy condition; a full tracer volume; a packet capture
    that dropped packets. A capture file at its cap censors the run (``capture_limit``), whenever the cap was
    reached. ``outcome`` is what the harness itself can observe. A ``completed`` run is
    only ``pending_merge``: whether it is valid is the merger's ``run_valid`` (it decides Hub bypass attempts, SCHEMA.md
    A3); the harness does not read flows for that.
    """
    reasons: list[str] = []
    failed_markers = sorted(p.name for p in (run_dir / "trace" / "h").glob("FAILED.*")) if (run_dir / "trace" / "h").exists() else []
    if failed_markers:
        reasons.append("writer_failure_marker")
    fatal: set[str] = set()
    corrupt = False
    flows = run_dir / "trace" / "n" / "flows.jsonl"
    if flows.exists():
        last = b"\n"
        with open(flows, "rb") as fh:
            for line in fh:
                last = line
                if not any(reason.encode() in line for reason in FATAL_PROXY_REASONS):
                    continue  # cheap pre-filter; the decision is on the parsed record, not on the text
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    corrupt = True  # a record that names a fatal reason and cannot be read
                    continue
                if isinstance(event, dict) and event.get("type") == "policy_block" and event.get("reason") in FATAL_PROXY_REASONS:
                    fatal.add(event["reason"])
        corrupt = corrupt or not last.endswith(b"\n")  # a last line without its newline: the recorder was cut off
    # The proxy's own announcement in the sidecar's container log: with sink_failure nothing can be written to the sink.
    proxy_condition = (record.get("condition_settings") or {}).get("network") == "proxy"
    sidecar_log = run_dir / "logs" / "sidecar.log"
    log_missing = proxy_condition and not (sidecar_log.is_file() and sidecar_log.stat().st_size > 0)
    unknown_fatal = False
    if sidecar_log.is_file():
        with open(sidecar_log, "rb") as fh:
            for line in fh:
                at = line.find(PROXY_FATAL_LOG_MARKER.encode())
                if at < 0:
                    continue
                reason = line[at + len(PROXY_FATAL_LOG_MARKER):].split(b")", 1)[0].decode("ascii", errors="replace")
                if reason in FATAL_PROXY_REASONS and b")" in line[at:]:
                    fatal.add(reason)
                else:
                    unknown_fatal = True
    reasons += [reason for reason in FATAL_PROXY_REASONS if reason in fatal]
    reasons += ["proxy_fatal_unknown"] if unknown_fatal else []
    reasons += ["flow_log_corrupt"] if corrupt else []
    reasons += ["sidecar_log_missing"] if log_missing else []
    tracer = exported.get("p", {})
    if tracer and tracer["bytes"] >= tracer["cap_bytes"] - 1024 * 1024:  # strace lost output to ENOSPC
        reasons.append("tracer_volume_full")
    if capture_stats.get("layout") == "per_phase":
        # SCHEMA.md A13. The scenario capture (run.pcap) keeps every rule below (rule 8). The build capture's loss
        # states (cap reached, kernel drops, unprocessed packets) are recorded in capture.build.loss_states and by
        # themselves neither censor nor invalidate; its unexpected death, a missing or corrupt file and missing
        # final statistics stay instrument failures (rule 9).
        # Third addendum: the scenario capture is at least as strict: its death, a missing or empty file, a corrupt
        # file and missing final statistics are instrument failures too, and so is a scenario phase that started
        # without a capture record. A build or scenario phase without a usable window on the observer's clock is
        # one as well (no silent fallback to the host's clock).
        build = capture_stats.get("build") or {}
        reasons += [f"build_{problem}" for problem in build.get("problems", [])]
        run = capture_stats.get("run")
        if isinstance(run, dict):
            reasons += [f"run_{problem}" for problem in run.get("problems", [])]
        elif record.get("scenario_phase_started"):
            reasons.append("run_capture_record_missing")
        if record.get("observer_windows_unusable"):
            reasons.append("observer_window_unusable")
        capture_stats = run if isinstance(run, dict) else {}
    if (capture_stats.get("dropped_by_kernel") or 0) > 0:  # the packet capture is incomplete; the count stays in "capture"
        reasons.append("capture_dropped")
    if (capture_stats.get("unprocessed_at_stop") or 0) > 0:  # packets still in tcpdump's buffer when it stopped: not in the pcap
        reasons.append("capture_unprocessed")
    if reasons and record["outcome"] not in ("refused", "harness_error"):
        first = record.get("instrument_failure_reason") if record["outcome"] == "instrument_failure" else None  # what a phase saw
        record["outcome"] = "instrument_failure"
        record["instrument_failure_reason"] = first or reasons[0]
        record["instrument_failure_reasons"] = list(dict.fromkeys(([first] if first else []) + reasons))
    # A capture at its cap is a censoring event whenever it happened: a phase that was running is stopped for it
    # (capture_limit), and a cap reached afterwards, while tcpdump drained its buffer, is found here.
    if capture_stats.get("reached_cap") and record["outcome"] not in ("refused", "harness_error", "instrument_failure"):
        censoring = record.get("censoring") or {}
        if record["outcome"] != "censored" or censoring.get("censor_reason") != "capture_limit":
            record["censoring"] = {"censored": True, "censored_at_utc": censoring.get("censored_at_utc"), "censor_reason": "capture_limit",
                                   "detected": "at_teardown", "outcome_before": record["outcome"],
                                   "censor_reason_before": censoring.get("censor_reason")}  # fmt: skip
            record["outcome"] = "censored"
    record["writer_failure_markers"] = failed_markers
    record["validity"] = "pending_merge" if record["outcome"] == "completed" else None


def keep_recipe(recipe_file: str | Path | None, run_dir: Path) -> dict[str, Any] | None:
    """Copy the recipe file into the run directory; its name and sha256 go into the manifest."""
    if recipe_file is None:
        return None
    source = Path(recipe_file)
    copy = run_dir / f"recipe{source.suffix}"
    run_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, copy)
    return {"file": copy.name, "sha256": sha256_file(copy), "source_path": str(source)}


def execute(recipe: Recipe, condition: str, run_dir: Path, allow_missing_components: bool = False,
            study: dict[str, Any] | None = None, recipe_file: str | Path | None = None,
            platform: str | None = None) -> dict[str, Any]:  # fmt: skip
    """Run one recipe under one condition. Always writes trace/run.json and manifest.json.

    ``study``: the block from :func:`admit_study`; without it the run is a software test, wherever it is written.
    """
    images.validate_platform(platform)
    cfg = CONDITIONS[condition]
    if platform and condition not in ("A-N", "A-NH"):
        raise Refused("platform retry requires A-N or A-NH (Layer P must be absent)")
    run_id = run_dir.name
    record: dict[str, Any] = {
        "schema": 1, "run_id": run_id, "harness_version": HARNESS_VERSION, "harness_source": None, "started_utc": utc_now(),
        "kind": "scenario_run",
        "software_test": study is None,  # decided by admission through a registry (--study), never by the directory
        "study": study,
        "repository": recipe.repository, "sha": recipe.sha, "scenario_id": recipe.scenario_id,
        "recipe": recipe.to_dict(), "condition": condition, "condition_settings": cfg,
        "limits": recipe.limits, "outcome": None, "exit_code": None,
        "censoring": {"censored": False, "censored_at_utc": None, "censor_reason": None},
        "seccomp_profile": SECCOMP_LOCK, "inferred_items": recipe.inferred_items(),
        "host": {"platform": host_platform.platform(), "python": host_platform.python_version()},
    }  # fmt: skip
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "trace").mkdir(exist_ok=True)
    if platform:
        record["platform"] = platform
        record["platform_retry"] = True
    kept_recipe = keep_recipe(recipe_file, run_dir)
    if study is not None and (kept_recipe is None or kept_recipe["sha256"] != study["recipe_sha256"]):
        raise Refused("the recipe file is not the one that was admitted for study")
    sb = Sandbox(run_id, run_dir, cfg["network"], limits=recipe.limits, allow_names=[h.host for h in recipe.allow_hosts],
                 python=recipe.python, capture_layout="per_phase", **({"platform": platform} if platform else {}),
                 **({"system_packages": recipe.system_packages} if recipe.system_packages else {}))  # fmt: skip
    manifest_extra: dict[str, Any] = {"environments": None, "working_copy_diff": None}
    if platform:
        manifest_extra.update(platform=platform, platform_retry=True)
    teardown_errors: list[str] = []
    failure: BaseException | None = None
    try:
        missing = []
        if cfg["network"] == "proxy" and not ADDON_PATH.exists():
            missing.append("proxy addon (Layer N flow log)")
        if cfg["H"] and not (BOOTSTRAP_DIR / "aibom_bootstrap" / "install.py").exists():
            missing.append("Python bootstrap (Layer H)")
        record["missing_components"] = missing
        if missing and not allow_missing_components:
            raise Refused(f"condition {condition} needs components that are not present: {missing}")
        if cfg["network"] == "gateway" and not recipe.calibration:
            raise Refused(f"{condition} is a no-proxy condition: it is run only on calibration recipes (calibration: true)")
        install_h = cfg["H"] and (BOOTSTRAP_DIR / "aibom_bootstrap" / "install.py").exists()

        sb.up()
        record["preflight"] = sb.preflight()
        record["source"] = fetch_source(sb, recipe.repository, recipe.sha, recipe.limits["build_wall_clock_s"])
        if not record["source"].get("ok"):
            if record["source"].get("refused"):
                raise Refused(f"fetch refused: {record['source']['refused']}")
            record["outcome"] = "fetch_failed"  # a funnel outcome; no fallback to a full clone
        else:
            items = recipe.provenance_items()
            prov = _utility(sb, "provenance", "check_provenance.py", [json.dumps(items)], {"/src": True})
            record["provenance_check"] = json.loads(sb.read_log(prov) or "[]")
            if not prov.ok:
                bad = [f"{p['where']}: {p['reason']}" for p in record["provenance_check"] if not p["ok"]] or ["check did not run"]
                raise Refused(f"provenance does not match the frozen tree: {bad}")
            copy = _utility(sb, "copy", "copy_repo.py", [], {"/src": True, "/work/repo": False})
            record["working_copy"] = json.loads(sb.read_log(copy) or "{}")
            if not copy.ok:
                raise Refused(f"the tree could not be copied into the working copy: {record['working_copy']}")

            run_env = scenario_env(sb, recipe, condition, run_phase=True)
            probe = sb.run_phase("envprobe", ["/bin/cat", "/proc/self/environ"], run_env, 30, mounts=M_SCENARIO, launcher="plain",
                                 workdir="/work/repo", network=False, watch=False)  # fmt: skip
            seen = dict(item.split("=", 1) for item in sb.read_log(probe).split("\0") if "=" in item)
            record["tracee_environment"] = {
                "variables": seen,
                "how": "read from /proc/self/environ of a process started through the launcher (setpriv, env -i) with the "
                       "run phase's variables, immediately before the build; the scenario is started the same way",
            }  # fmt: skip
            if not probe.ok or seen != run_env:
                raise InstrumentFailure(f"the child's environment is not the one the harness set: {sorted(set(seen) ^ set(run_env))}")

            script = "".join(f"echo '+ aibom-setup[{i}]' >&2\n{c.command}\n" for i, c in enumerate(recipe.setup))
            # A13 rules 6 and 7: build.pcap covers the setup commands and nothing else; a recipe without setup has no
            # build capture. The boundary procedure follows the build whatever its result.
            if recipe.setup:
                sb.prepare_keylog("build")  # an empty key log exists even if no TLS connection is made
                sb.start_capture("build")
            build = sb.run_phase("build", ["/bin/bash", "-e", "-c", script or "true"], scenario_env(sb, recipe, condition, run_phase=False),
                                 recipe.limits["build_wall_clock_s"], mounts=M_SCENARIO, launcher="plain", workdir="/work/repo")  # fmt: skip
            if recipe.setup:
                sb.capture_boundary(build)
            record["outcome"] = _phase_outcome(sb, build, "build", record)
            if record["outcome"] is None and not build.ok:
                record["outcome"] = "build_failed"
            if record["outcome"] is None:
                if install_h:
                    record["bootstrap_installed_into"] = sb.install_bootstrap()
                # Between the two captures only helpers without network run (install-bootstrap, snapshot-before).
                before = env_snapshot(sb, "snapshot-before", ["/work/env"])  # recorded only: no outcome depends on it
                sb.prepare_keylog("run")
                sb.start_run_capture()  # quiescence proof, then the capture; returns when tcpdump is listening
                record["scenario_phase_started"] = True
                run = sb.run_phase("run", ["/bin/bash", "-c", recipe.scenario.command], run_env, recipe.limits["wall_clock_s"],
                                   mounts=M_SCENARIO, launcher="strace" if cfg["P"] else "plain", workdir="/work/repo",
                                   memory_total_mb=recipe.limits.get("memory_total_mb"))  # fmt: skip
                sb.set_capture_phase("run", run)
                sb.stop_run_capture()  # before snapshot-after, inventory, diff: those are not in run.pcap
                record["exit_code"] = run.exit_code
                record["outcome"] = _phase_outcome(sb, run, "run", record) or ("completed" if run.exit_code == 0 else "scenario_failed")
                after = env_snapshot(sb, "snapshot-after", ["/work/env"])
                manifest_extra["environment_snapshots"] = {"before_run": before, "after_run": after}
                record["env_changed_during_run"] = env_changes(before, after)
            inventory = _utility(sb, "inventory", "inventory_envs.py", [], {"/work/env": True, "/work/repo": True})
            manifest_extra["environments"] = json.loads(sb.read_log(inventory)) if inventory.ok else {"error": sb.read_log(inventory, "stderr")[-800:]}
            diff = _utility(sb, "diff", "diff_repo.py", [], {"/src": True, "/work/repo": True})
            manifest_extra["working_copy_diff"] = json.loads(sb.read_log(diff)) if diff.ok else {"error": sb.read_log(diff, "stderr")[-800:]}
            late = sb.observer_problem()  # the helper phases above do not watch the observers; look once more before teardown
            if late in ("sidecar_stopped", "capture_stopped") and record["outcome"] != "instrument_failure":
                record["outcome"], record["instrument_failure_reason"] = "instrument_failure", late
    except BaseException as exc:
        failure = exc
        record["outcome"] = ("refused" if isinstance(exc, Refused) else "instrument_failure" if isinstance(exc, InstrumentFailure)
                             else "harness_error")  # fmt: skip
        record["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        with interrupts_deferred():  # the record is written whatever arrives; a pending interrupt is delivered after
            try:
                sb.down()
            except TeardownError as exc:
                teardown_errors = exc.errors
            record["observer_windows_unusable"] = [p.name for p in sb.phases if p.name in ("build", "run") and p.observer_started_utc is None]
            finalize_outcome(record, run_dir, sb.exported, sb.capture_stats)
            record.update({
                "ended_utc": utc_now(),
                "network": {"mode": sb.network, "internal": sb.int_net, "external": sb.ext_net, "subnet": str(sb.subnet),
                            "sidecar_addr": sb.sidecar_addr, "scenario_addr": sb.scenario_addr, "host_addresses": sb.host_addrs},
                "allow_list": {"names": sb.allow_names, "suffixes": sb.allow_suffixes},
                "images": {k: {"tag": sb.image_tags[k], "id": sb.image_ids.get(k)} for k in sb.image_tags},
                "image_lock": sb.image_lock,  # the entries as read, under a shared lock, before the first container
                "proxy_addon": bool(sb.use_addon and sb.network == "proxy"),
                "phases": [asdict(p) for p in sb.phases],
                "download_budget": sb.budget_exceeded,
                "host_output_bound": sb.host_output,
                "trace_export": sb.exported,
                "sidecar_log": sb.sidecar_log,  # logs/sidecar.log: bytes of the container log, bytes kept, truncated or not
                # SCHEMA.md A13 rule 7: {layout: "per_phase", build: {...} | null (no setup), run: {...} | null (never
                # reached), boundary_clean}. The pipeline reads it by these names.
                "capture": sb.capture_stats,
                "capture_boundary": sb.boundary,  # what the boundary procedure saw; null without a build capture
                "harness_source": sb.harness_source,  # the snapshot of src/aibom_v2 the containers mounted
                # Host clock minus the sidecar's, measured once at bring-up; phases[] carry both clocks.
                "host_minus_observer_clock_s": sb.clock["host_minus_observer_clock_s"],
                "observer_clock": sb.clock,
                "events": sb.events,
                "teardown_errors": teardown_errors,
            })  # fmt: skip
            (run_dir / "trace").mkdir(parents=True, exist_ok=True)
            (run_dir / "trace" / "run.json").write_text(json.dumps(record, indent=1, default=str) + "\n", encoding="utf-8")
            manifest = {"schema": 1, "run_id": run_id, "written_utc": utc_now(), "recipe": kept_recipe, **manifest_extra, "files": build_manifest(run_dir)}
            (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    if failure is not None and not isinstance(failure, HarnessError):
        raise failure
    if teardown_errors:
        raise TeardownError(teardown_errors)
    return record


# --------------------------------------------------------------------------- `clean`


def _pid_alive(pid: str) -> bool:
    try:
        os.kill(int(pid), 0)
    except (ProcessLookupError, ValueError):
        return False
    except PermissionError:
        return True
    return True


def clean(run_id: str | None) -> dict[str, list[str]]:
    """Remove sandbox objects of finished runs: labelled by this harness, and whose harness process is gone."""
    removed: dict[str, list[str]] = {"containers": [], "volumes": [], "networks": []}
    flt = f"label={LABEL_RUN}={run_id}" if run_id else f"label={LABEL_RUN}"
    fmt = "{{.Name}}\t{{.Label \"" + LABEL_PID + "\"}}"
    plan = (
        ("containers", ["ps", "-a", "--format", fmt.replace("{{.Name}}", "{{.Names}}")], ["rm", "--force"]),
        ("volumes", ["volume", "ls", "--format", fmt], ["volume", "rm"]),
        ("networks", ["network", "ls", "--format", fmt], ["network", "rm"]),
    )
    for kind, list_args, rm_args in plan:
        for line in docker(*list_args, "--filter", flt).stdout.splitlines():
            name, _, pid = line.partition("\t")
            if not name.startswith("aibom-") or (pid and _pid_alive(pid) and not run_id):
                continue  # not ours, or its harness is still running
            docker(*rm_args, name)
            removed[kind].append(name)
    return removed


# --------------------------------------------------------------------------- command line

EXIT_BY_OUTCOME = {"refused": 1, "instrument_failure": 2, "harness_error": 2}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aibom_v2.sandbox.harness", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_build = sub.add_parser("build-images", help="build the images and write images.lock.json")
    p_build.add_argument("--python", action="append", help="python version of a scenario base image (repeatable)")
    p_build.add_argument("--scenario-only", action="store_true", help="build only the scenario base images named by --python")
    p_build.add_argument("--tool-node", action="store_true", help="also build the Node image for npm-distributed tools")
    p_layer = sub.add_parser("build-l1-layer", help="build and lock documented system packages for an L1 recipe")
    p_layer.add_argument("--recipe", required=True)
    p_layer.add_argument("--platform", choices=[images.PLATFORM])
    p_run = sub.add_parser("run", help="run one recipe under one condition")
    p_build.add_argument("--platform", choices=[images.PLATFORM], help="build separate amd64 scenario images")
    p_run.add_argument("--platform", choices=[images.PLATFORM], help="retry build/run under amd64 emulation without Layer P")
    p_run.add_argument("--recipe", required=True)
    p_run.add_argument("--condition", choices=sorted(CONDITIONS))
    p_run.add_argument("--out", required=True)
    p_run.add_argument("--allow-missing-components", action="store_true",
                       help="software tests only: run although the proxy addon or the bootstrap is absent")  # fmt: skip
    p_tool = sub.add_parser("tool-run", help="run a third-party AIBOM generator on a frozen target repository")
    p_tool.add_argument("--recipe", required=True)
    p_tool.add_argument("--out", required=True)
    for sub_parser in (p_run, p_tool):
        sub_parser.add_argument("--study", metavar="REGISTRY", help="admit the run as a study run: the recipe file's sha256 must be "
                                "listed in this registry; without it the run is a software test")  # fmt: skip
    p_esc = sub.add_parser("escape-tests", help="run the negative escape tests and the positive checks")
    p_esc.add_argument("--mode", choices=["proxy", "gateway", "both"], default="both")
    p_esc.add_argument("--python", action="append", help="scenario image to test (repeatable; default 3.11)")
    p_clean = sub.add_parser("clean", help="remove sandbox objects of finished runs")
    p_clean.add_argument("--run", help="only this run id (removed even if its harness pid looks alive)")
    args = parser.parse_args(argv)

    def _terminate(signum, frame):
        raise KeyboardInterrupt(f"signal {signum}")

    signal.signal(signal.SIGTERM, _terminate)
    try:
        if args.cmd == "build-images":
            if args.platform and (not args.scenario_only or not args.python or args.tool_node):
                raise Refused("amd64 builds require --scenario-only and explicit --python versions, without --tool-node")
            print(json.dumps(images.build_images(args.python or ([] if args.tool_node and args.scenario_only else [images.DEFAULT_PYTHON]), args.scenario_only, args.tool_node, **({"platform": args.platform} if args.platform else {})), indent=1))
            return 0
        if args.cmd == "build-l1-layer":
            print(json.dumps(images.build_l1_layer(load_recipe(args.recipe), args.platform), indent=1))
            return 0
        if args.cmd == "run":
            recipe = load_recipe(args.recipe)
            condition = args.condition or recipe.condition
            if condition is None:
                raise HarnessError("no condition: pass --condition or set it in the recipe")
            run_dir = run_dir_for(args.out, "scenario_run", study=bool(args.study))
            study = admit_study(args.recipe, args.study, SCENARIO_KINDS, run_dir) if args.study else None
            record = execute(recipe, condition, run_dir, args.allow_missing_components, study=study, recipe_file=args.recipe, **({"platform": args.platform} if args.platform else {}))
            print(json.dumps({k: record.get(k) for k in ("run_id", "condition", "outcome", "exit_code", "censoring", "error")}, indent=1))
            return EXIT_BY_OUTCOME.get(record["outcome"], 0)
        if args.cmd == "tool-run":
            from . import tool_recipe, toolrun

            tool = tool_recipe.load(args.recipe)
            run_dir = run_dir_for(args.out, "tool_run", study=bool(args.study))
            study = admit_study(args.recipe, args.study, TOOL_KINDS, run_dir) if args.study else None
            record = toolrun.execute_tool(tool, run_dir, study=study, recipe_file=args.recipe)
            keys = ("run_id", "kind", "outcome", "exit_code", "wall_time_s", "software_test", "error")
            print(json.dumps({**{k: record.get(k) for k in keys}, "tool": record["tool"]["name"], "target": record["target"]["repository"]}, indent=1))
            return EXIT_BY_OUTCOME.get(record["outcome"], 0)
        if args.cmd == "escape-tests":
            from . import escape

            return escape.main(["proxy", "gateway"] if args.mode == "both" else [args.mode], args.python)
        if args.cmd == "clean":
            print(json.dumps(clean(args.run), indent=1))
            return 0
    except RecipeError as exc:
        print("recipe refused:\n  " + "\n  ".join(exc.problems), file=sys.stderr)
        return 1
    except TeardownError:
        return 3
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except HarnessError as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
