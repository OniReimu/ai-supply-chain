"""Recipe format of EXP-2026-003 (design v3, "Recipe"): one file per repository-scenario.

A recipe is a YAML or JSON mapping::

    schema: 1
    repository: https://github.com/<owner>/<name>
    sha: <40 hex>
    scenario_id: <short id>                      # optional, default "default"
    python: "3.11"
    base_image: aibom-scenario-base:py3.11       # optional; must agree with `python`
    setup:                                       # build phase, in order
      - command: "uv venv /work/env/venv"
        inferred: true
      - command: "pip install -r requirements.txt"
        provenance: {file: README.md, line_start: 12, line_end: 12, quote: "pip install -r requirements.txt"}
    scenario:
      command: "python run.py --model gpt2"
      provenance: {file: README.md, line_start: 20, line_end: 20, quote: "python run.py --model gpt2"}
    environment:
      WANDB_MODE: {value: "disabled", inferred: true}
    allow_hosts:                                 # exact names only; suffixes exist only in the harness's built-in list
      - {host: download.pytorch.org, provenance: {...}}
    limits: {memory_mb: 3072, cpus: 4, pids: 512, wall_clock_s: 3600, download_budget_bytes: 2000000000, ...}
    condition: P-xoff                            # optional; the harness --condition overrides it
    calibration: true                            # optional; required for the no-proxy conditions (R-xoff, R-xon)

Every command, environment value and extra host carries either ``provenance``
(file, line_start, line_end, quote: the documentary source at the frozen
commit) or ``inferred: true`` (completed by the researcher; reported apart).

Validation refuses: a sha that is not 40 hex digits; a credential-looking
variable with a value that is not a placeholder; any value shaped like a real
token; an item with neither provenance nor ``inferred: true``; absolute host
paths; variables the harness owns; loader, shell-start-up and command-resolution
variables (``LD_*``, ``PATH``, ``PYTHONPATH``, ``BASH_ENV``, ``ENV``,
``GCONV_PATH`` and the like); a suffix in ``allow_hosts``; unknown keys.

Validation here checks shapes. That each provenance object matches the frozen
tree (file, line range, quote) is checked by the harness after the fetch,
inside the sandbox (``payloads/check_provenance.py``).
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

CONDITIONS: dict[str, dict[str, Any]] = {
    # code: network path, sensors inside the process tree (H = Python hooks, P = strace), Xet transport
    "A-N": {"network": "proxy", "H": False, "P": False, "xet": "off"},
    "A-NH": {"network": "proxy", "H": True, "P": False, "xet": "off"},
    "A-NP": {"network": "proxy", "H": False, "P": True, "xet": "off"},
    "P-xoff": {"network": "proxy", "H": True, "P": True, "xet": "off"},
    # "gateway" = SNI-checked pass-through in the sidecar, no interception; calibration recipes only
    "R-xoff": {"network": "gateway", "H": True, "P": True, "xet": "off"},
    "R-xon": {"network": "gateway", "H": True, "P": True, "xet": "default"},
    "P-xon": {"network": "proxy", "H": True, "P": True, "xet": "default"},
}

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY_RE = re.compile(r"^https://github\.com/[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SCENARIO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
PYTHON_RE = re.compile(r"^3\.([89]|1[0-4])$")

# A variable looks like a credential when one of its underscore-separated words is one of these (so HF_TOKEN and
# WANDB_API_KEY do, TOKENIZERS_PARALLELISM does not).
CREDENTIAL_WORDS = frozenset(
    {"TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL", "CREDENTIALS", "APIKEY",
     "KEY", "KEYS", "AUTH", "COOKIE", "COOKIES"}
)  # fmt: skip


def looks_like_credential(name: str) -> bool:
    return bool(CREDENTIAL_WORDS & set(name.upper().split("_")))


PLACEHOLDER_RE = re.compile(r"^(|([A-Za-z]{1,4}[-_])?(placeholder|dummy|x{3,})|<[^<>]{1,60}>)$", re.I)
TOKEN_SHAPE_RE = re.compile(
    r"(hf_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}"
    r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
# Paths of the machine the harness runs on. Paths inside the container (/src, /work, /tmp, /trace, /usr ...) are fine.
HOST_PATH_RE = re.compile(
    r"(?:^|[\s\"'=:,(])(/Users/|/home/|/root(?:/|\b)|/Volumes/|/private/|/var/folders/|/mnt/|/media/|~[/\w]|[A-Za-z]:\\)"
)

RESERVED_ENV_EXACT = frozenset(
    {
        "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "NODE_EXTRA_CA_CERTS",
        "SSLKEYLOGFILE", "HF_HOME", "HF_HUB_DISABLE_XET", "HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE",
        "HF_DATASETS_OFFLINE", "HOME", "PYTHONHTTPSVERIFY",
    }
)  # fmt: skip
RESERVED_ENV_PREFIXES = ("AIBOM_",)

# Variables that make a loader, a shell or an interpreter run code or resolve commands from somewhere else. They are
# refused whatever their value: the traced child would otherwise start with repository-chosen code already loaded, or
# with the Layer H bootstrap switched off, before the first documented command runs.
DANGEROUS_ENV_EXACT = frozenset(
    {
        "PATH", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "IFS", "CDPATH", "GLOBIGNORE",
        "GCONV_PATH", "LOCPATH", "NLSPATH", "HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS", "RESOLV_HOST_CONF",
        "TZDIR", "MALLOC_TRACE", "GETCONF_DIR",
        "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONNOUSERSITE", "PYTHONINSPECT",
        "PYTHONBREAKPOINT", "PYTHONEXECUTABLE", "PYTHONSAFEPATH", "PYTHONPLATLIBDIR", "PYTHONPYCACHEPREFIX",
        "PERL5LIB", "PERLLIB", "PERL5OPT", "RUBYOPT", "RUBYLIB", "NODE_OPTIONS", "NODE_PATH",
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH", "OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES",
    }
)  # fmt: skip
DANGEROUS_ENV_PREFIXES = ("LD_", "DYLD_", "BASH_FUNC_", "GIT_", "GLIBC_", "MALLOC_")

LIMIT_BOUNDS: dict[str, tuple[float, float]] = {
    "memory_mb": (128, 65536),
    "cpus": (0.25, 64),
    "pids": (16, 4096),
    "wall_clock_s": (5, 4 * 3600),
    "build_wall_clock_s": (5, 4 * 3600),
    "download_budget_bytes": (1_000_000, 20_000_000_000),
    "max_requests_per_minute": (10, 100_000),
    "max_concurrent_flows": (1, 4096),
    "env_mb": (16, 65536),      # /work/env
    "hf_mb": (16, 65536),       # /work/hf
    "src_mb": (8, 8192),        # /src: the fetched tree (read-only after the fetch)
    "repo_mb": (8, 65536),      # /work/repo: the writable working copy
    "trace_mb": (16, 8192),     # /trace/p: Layer P, written by the tracer
    "trace_hk_mb": (4, 1024),   # /trace: Layer H events and the TLS key log, written by the observed code
    "tmp_mb": (8, 8192),
    "store_inodes": (4096, 4_000_000),  # inode limit (nr_inodes) of /work/env, /work/hf, /work/repo and /tmp, each (A13)
    "trace_inodes": (4096, 2_000_000),  # inode limit of /trace/p (Layer P)
    "memory_total_mb": (128, 65536),  # optional (SCHEMA.md A13 rule 3): hard memory limit of the scenario phase
    "pcap_mb": (16, 65536),     # hard cap of the scenario phase's packet capture on the host (run.pcap)
    "build_pcap_mb": (16, 8192),  # hard cap of the build capture (build.pcap); reaching it does not censor (A13 rule 9)
    "capture_buffer_kib": (1024, 1048576),  # tcpdump -B: kernel buffer of the capture (memory of the Docker VM)
}  # fmt: skip
DEFAULT_LIMITS: dict[str, float] = {
    "memory_mb": 2048,
    "cpus": 4,
    "pids": 512,
    "wall_clock_s": 3600,
    "build_wall_clock_s": 3600,
    "download_budget_bytes": 1_000_000_000,
    "max_requests_per_minute": 6000,
    "max_concurrent_flows": 256,
    "env_mb": 1536,
    "hf_mb": 768,
    "src_mb": 192,
    "repo_mb": 384,
    "trace_mb": 192,
    "trace_hk_mb": 32,
    "tmp_mb": 256,
    # A default PyTorch + transformers install by pip takes 35,359 inodes, the node_modules of react-scripts 5.0.1
    # 42,495 (data/v2/sandbox_selftest/_wpd_logs/a13_inode_count.log); 200,000 holds four to five of either.
    "store_inodes": 200_000,
    "trace_inodes": 65536,
    "pcap_mb": 2048,
    "build_pcap_mb": 256,
    "capture_buffer_kib": 262144,
}  # memory_total_mb has no default: without it the scenario phase gets the calculated limit, like every other phase


class RecipeError(ValueError):
    """The recipe is refused. ``problems`` lists every reason found."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class Provenance:
    file: str
    line_start: int
    line_end: int
    quote: str


@dataclass(frozen=True)
class Command:
    command: str
    provenance: Provenance | None
    inferred: bool


@dataclass(frozen=True)
class EnvVar:
    name: str
    value: str
    provenance: Provenance | None
    inferred: bool


@dataclass(frozen=True)
class AllowHost:
    host: str  # an exact name; a recipe cannot add a suffix
    provenance: Provenance | None
    inferred: bool


# Debian package names and exact versions; no apt patterns, shell syntax or ranges.
PACKAGE_NAME_RE = re.compile(r"[a-z0-9][a-z0-9+.-]+\Z")
PACKAGE_VERSION_RE = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~]*(?:-[A-Za-z0-9.+~]+)*\Z")


@dataclass(frozen=True)
class SystemPackage:
    name: str
    version: str
    inferred: bool
    l1_class: int
    documented_at: Provenance


@dataclass(frozen=True)
class Recipe:
    repository: str
    sha: str
    scenario_id: str
    python: str
    base_image: str
    setup: tuple[Command, ...]
    scenario: Command
    environment: tuple[EnvVar, ...]
    allow_hosts: tuple[AllowHost, ...]
    limits: dict[str, float] = field(default_factory=dict)
    condition: str | None = None
    calibration: bool = False

    level: str | None = None
    system_packages: tuple[SystemPackage, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        # Preserve legacy recipe content hashes for recipes without the new fields.
        if self.level is None:
            result.pop("level")
        if not self.system_packages:
            result.pop("system_packages")
        return result

    def provenance_items(self) -> list[dict[str, Any]]:
        """Every documentary claim of the recipe, for the check against the frozen tree."""
        items = [(f"setup[{i}]", c.provenance) for i, c in enumerate(self.setup)]
        items.append(("scenario", self.scenario.provenance))
        items += [(f"environment.{v.name}", v.provenance) for v in self.environment]
        items += [(f"allow_hosts[{i}]", h.provenance) for i, h in enumerate(self.allow_hosts)]
        items += [(f"system_packages[{i}].documented_at", p.documented_at) for i, p in enumerate(self.system_packages)]
        return [{"where": where, **asdict(prov)} for where, prov in items if prov is not None]

    def inferred_items(self) -> list[str]:
        items = [f"setup[{i}]" for i, c in enumerate(self.setup) if c.inferred]
        items += ["scenario"] if self.scenario.inferred else []
        items += [f"environment.{v.name}" for v in self.environment if v.inferred]
        items += [f"allow_hosts[{i}]" for i, h in enumerate(self.allow_hosts) if h.inferred]
        items += [f"system_packages[{i}]" for i, p in enumerate(self.system_packages) if p.inferred]
        return items


def _check_source(obj: Any, where: str, problems: list[str]) -> tuple[Provenance | None, bool]:
    """Provenance or ``inferred: true``; exactly one of them."""
    inferred = obj.get("inferred", False)
    prov = obj.get("provenance")
    if not isinstance(inferred, bool):
        problems.append(f"{where}: inferred must be true or false")
        inferred = False
    if prov is None:
        if not inferred:
            problems.append(f"{where}: no provenance and not marked inferred: true")
        return None, inferred
    if inferred:
        problems.append(f"{where}: has both provenance and inferred: true")
    if not isinstance(prov, dict) or set(prov) != {"file", "line_start", "line_end", "quote"}:
        problems.append(f"{where}: provenance needs exactly file, line_start, line_end, quote")
        return None, inferred
    file_, start, end, quote = prov["file"], prov["line_start"], prov["line_end"], prov["quote"]
    ok = True
    if not isinstance(file_, str) or not file_ or file_.startswith(("/", "~")) or ".." in Path(file_).parts or "\\" in file_:
        problems.append(f"{where}: provenance.file must be a path relative to the repository root")
        ok = False
    for key, value in (("line_start", start), ("line_end", end)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            problems.append(f"{where}: provenance.{key} must be a positive integer")
            ok = False
    if ok and end < start:
        problems.append(f"{where}: provenance.line_end is before line_start")
        ok = False
    if not isinstance(quote, str) or not quote.strip():
        problems.append(f"{where}: provenance.quote is empty")
        ok = False
    return (Provenance(file_, start, end, quote) if ok else None), inferred


def _check_text(text: str, where: str, problems: list[str]) -> None:
    if HOST_PATH_RE.search(text):
        problems.append(f"{where}: contains an absolute host path")
    if TOKEN_SHAPE_RE.search(text):
        problems.append(f"{where}: contains something shaped like a real credential")
    if "\x00" in text:
        problems.append(f"{where}: contains a NUL byte")


def _check_command(obj: Any, where: str, problems: list[str]) -> Command | None:
    if not isinstance(obj, dict) or set(obj) - {"command", "provenance", "inferred"}:
        problems.append(f"{where}: expected a mapping with command and provenance or inferred")
        return None
    command = obj.get("command")
    if not isinstance(command, str) or not command.strip():
        problems.append(f"{where}: command is empty")
        return None
    _check_text(command, where, problems)
    prov, inferred = _check_source(obj, where, problems)
    return Command(command, prov, inferred)


def validate(data: Any) -> Recipe:
    """Return the validated recipe or raise :class:`RecipeError` listing every problem."""
    problems: list[str] = []
    if not isinstance(data, dict):
        raise RecipeError(["recipe is not a mapping"])
    known = {"schema", "repository", "sha", "scenario_id", "python", "base_image", "setup", "scenario",
             "environment", "allow_hosts", "limits", "condition", "calibration", "level", "system_packages"}  # fmt: skip
    for key in sorted(set(data) - known):
        problems.append(f"unknown key: {key}")
    if data.get("schema") != 1:
        problems.append("schema must be 1")

    repository = data.get("repository")
    if not isinstance(repository, str) or not REPOSITORY_RE.match(repository) or repository.endswith(".git"):
        problems.append("repository must be https://github.com/<owner>/<name> (no .git suffix, no other scheme or host)")
    sha = data.get("sha")
    if not isinstance(sha, str) or not SHA_RE.match(sha):
        problems.append("sha must be the full 40 lower-case hex digits of the frozen commit")
    scenario_id = data.get("scenario_id", "default")
    if not isinstance(scenario_id, str) or not SCENARIO_ID_RE.match(scenario_id):
        problems.append("scenario_id must match [a-z0-9][a-z0-9_-]{0,39}")
    python = data.get("python", "3.11")
    if not isinstance(python, str) or not PYTHON_RE.match(python):
        problems.append('python must be a quoted minor version such as "3.11"')
        python = "3.11"
    base_image = data.get("base_image", f"aibom-scenario-base:py{python}")
    if base_image != f"aibom-scenario-base:py{python}":
        problems.append(f"base_image must be aibom-scenario-base:py{python} (the tag follows the python field)")

    level = data.get("level")
    if "level" in data and level not in ("L0", "L1"):
        problems.append("level must be L0 or L1")
    packages_raw = data.get("system_packages", [])
    system_packages: list[SystemPackage] = []
    if "system_packages" in data and level != "L1":
        problems.append("system_packages requires level: L1")
    if not isinstance(packages_raw, list):
        problems.append("system_packages must be a list")
    else:
        names: set[str] = set()
        for i, item in enumerate(packages_raw):
            where = f"system_packages[{i}]"
            keys = {"name", "version", "inferred", "l1_class", "documented_at"}
            if not isinstance(item, dict) or set(item) != keys:
                problems.append(f"{where}: needs exactly name, version, inferred, l1_class, documented_at")
                continue
            name, version = item["name"], item["version"]
            if not isinstance(name, str) or not PACKAGE_NAME_RE.fullmatch(name):
                problems.append(f"{where}: invalid Debian package name")
                continue
            if name in names:
                problems.append(f"{where}: duplicate package name {name}")
            names.add(name)
            if not isinstance(version, str) or not PACKAGE_VERSION_RE.fullmatch(version):
                problems.append(f"{where}: version must be an exact Debian version string")
            if item["inferred"] is not True or type(item["l1_class"]) is not int or item["l1_class"] != 5:
                problems.append(f"{where}: requires inferred: true and l1_class: 5")
            prov, _ = _check_source({"provenance": item["documented_at"]}, where, problems)
            if prov is not None:
                if not re.search(r"(?<![a-z0-9+.-])" + re.escape(name) + r"(?![a-z0-9+-]|\.[a-z0-9+.-])", prov.quote):
                    problems.append(f"{where}: documented_at.quote must literally name {name}")
                system_packages.append(SystemPackage(name, version, True, 5, prov))

    setup_raw = data.get("setup", [])
    setup: list[Command] = []
    if not isinstance(setup_raw, list):
        problems.append("setup must be a list")
    else:
        for i, item in enumerate(setup_raw):
            cmd = _check_command(item, f"setup[{i}]", problems)
            if cmd:
                setup.append(cmd)
    scenario = _check_command(data.get("scenario"), "scenario", problems)

    env_raw = data.get("environment", {})
    environment: list[EnvVar] = []
    if not isinstance(env_raw, dict):
        problems.append("environment must be a mapping of name to {value, provenance | inferred}")
    else:
        for name, item in env_raw.items():
            where = f"environment.{name}"
            if not isinstance(name, str) or not ENV_NAME_RE.match(name):
                problems.append(f"{where}: not a valid variable name")
                continue
            if name in RESERVED_ENV_EXACT or name.startswith(RESERVED_ENV_PREFIXES):
                problems.append(f"{where}: this variable is set by the harness and cannot be set by a recipe")
                continue
            if name in DANGEROUS_ENV_EXACT or name.startswith(DANGEROUS_ENV_PREFIXES):
                problems.append(f"{where}: loader, shell-start-up and command-resolution variables are refused")
                continue
            if not isinstance(item, dict) or set(item) - {"value", "provenance", "inferred"} or not isinstance(item.get("value"), str):
                problems.append(f"{where}: expected {{value: <string>, provenance | inferred}}")
                continue
            value = item["value"]
            if looks_like_credential(name) and not PLACEHOLDER_RE.match(value):
                problems.append(f"{where}: credential-looking variable with a non-placeholder value")
            _check_text(value, where, problems)
            prov, inferred = _check_source(item, where, problems)
            environment.append(EnvVar(name, value, prov, inferred))

    hosts_raw = data.get("allow_hosts", [])
    allow_hosts: list[AllowHost] = []
    if not isinstance(hosts_raw, list):
        problems.append("allow_hosts must be a list")
    else:
        for i, item in enumerate(hosts_raw):
            where = f"allow_hosts[{i}]"
            if isinstance(item, dict) and "suffix" in item:
                problems.append(f"{where}: a recipe adds exact names only; suffix matching is reserved to the harness's built-in list")
                continue
            if not isinstance(item, dict) or set(item) - {"host", "provenance", "inferred"}:
                problems.append(f"{where}: expected {{host, provenance | inferred}}")
                continue
            host = item.get("host")
            if (
                not isinstance(host, str)
                or not HOST_RE.match(host)
                or host == "localhost"
                or host.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa"))
            ):
                problems.append(f"{where}: host must be a public DNS name (lower case, no IP literal, no wildcard, no port)")
                continue
            prov, inferred = _check_source(item, where, problems)
            allow_hosts.append(AllowHost(host, prov, inferred))

    limits = dict(DEFAULT_LIMITS)
    limits_raw = data.get("limits", {})
    if not isinstance(limits_raw, dict):
        problems.append("limits must be a mapping")
    else:
        for key, value in limits_raw.items():
            if key not in LIMIT_BOUNDS:
                problems.append(f"limits.{key}: unknown limit")
                continue
            low, high = LIMIT_BOUNDS[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
                problems.append(f"limits.{key}: must be a number in [{low}, {high}]")
                continue
            limits[key] = value
    for key in limits:
        if key != "cpus" and float(limits[key]) != int(limits[key]):
            problems.append(f"limits.{key}: must be a whole number")

    condition = data.get("condition")
    if condition is not None and condition not in CONDITIONS:
        problems.append(f"condition must be one of {', '.join(CONDITIONS)}")
    calibration = data.get("calibration", False)
    if not isinstance(calibration, bool):
        problems.append("calibration must be true or false")
        calibration = False

    if problems or scenario is None:
        raise RecipeError(problems or ["scenario is missing"])
    return Recipe(
        repository=repository,
        sha=sha,
        scenario_id=scenario_id,
        python=python,
        base_image=base_image,
        setup=tuple(setup),
        scenario=scenario,
        environment=tuple(environment),
        allow_hosts=tuple(allow_hosts),
        limits={k: (v if k == "cpus" else int(v)) for k, v in limits.items()},
        condition=condition,
        calibration=calibration,
        level=level,
        system_packages=tuple(system_packages),
    )


def load(path: str | Path) -> Recipe:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        data = json.loads(text)
    else:
        import yaml  # only YAML recipes need PyYAML

        data = yaml.safe_load(text)
    return validate(data)
