"""Tool recipe of EXP-2026-002: run a third-party AIBOM generator on a frozen repository, as untrusted code.

One YAML or JSON mapping per (tool, configuration, target)::

    schema: 1
    kind: tool_run
    tool:
      name: trusera-ai-bom
      version: "3.6.0"
      configuration: default                 # short id of this configuration of the tool
      distribution: ai-bom                   # name the installed distribution declares (git and url sources: required)
      source: {pypi: ai-bom, version: "3.6.0"}          # or {npm: "@scope/name", version: ...}
                                                        # or {git: https://github.com/<owner>/<name>, commit: <40 hex>}
                                                        # or {url: https://.../binary, sha256: <64 hex>}
    runtime: {python: "3.11"}                # or {node: "24.9.0"}: the exact Node version of the locked image
    tool_install:                            # how the tool itself gets installed; the documented line it stands for
      provenance: {repository: https://github.com/Trusera/ai-bom, commit: <40 hex>, file: README.md,
                   line_start: 46, line_end: 46, quote: "pipx install ai-bom"}
      adapted: "the harness installs the fetched wheel into a venv"
      args: ["--no-compile"]                 # pypi, npm: extra options of the generated command
      command: "... {source}"                # git only: the documented command, on the fetched tree
    install:                                 # further build-phase steps; may use {artifact} and {source}
      - command: "/work/env/venv/bin/pip install -r {source}/requirements.txt"
        provenance: {...}
    target: {repository: https://github.com/<owner>/<name>, sha: <40 hex>}
    run:
      entry_point: {console_script: ai-bom}  # or {bin: name} (npm), {python_module: pkg, path: src} (git), {file: bin/x} (url)
      command: "{entry} scan {target} -f cyclonedx -o {out}/bom.cdx.json"
      provenance: {...}
    outputs: [{path: bom.cdx.json, max_mb: 16}]
    environment: {NAME: {value: ..., provenance | inferred}}
    allow_hosts: [{host: osv.dev, provenance | inferred}]   # exact names only
    limits: {memory_mb: ..., wall_clock_s: ..., ...}

The tool itself is installed by the harness from what it fetched and hashed, never by name: ``pip install <the
fetched wheel or sdist>`` into ``/work/env/venv`` for ``pypi``, ``npm install --prefix /work/env/npm <the fetched
tarball>`` for ``npm``; for ``git`` the recipe's ``tool_install.command`` runs on the fetched tree (``{source}``); a
``url`` source is the fetched file (``{artifact}``), unpacked by an ``install`` step if need be. An ``install`` or
``tool_install`` command that names the tool's package without ``{artifact}`` or ``{source}`` is refused.

``{entry}`` is the entry point, resolved by the harness and checked before the run to belong to the installed tool;
the run command starts with it. ``{target}`` is the writable copy of the target repository (``/work/target``) and
``{out}`` the output directory (``/work/out``); both must appear in the run command.

Every command, variable and host carries ``provenance`` (the tool's own documentation: a file and lines in a
repository at a commit, or a URL, with the quoted text) or ``inferred: true``. ``adapted`` says how a command departs
from the quoted line. A provenance object that points into the tool's own git source at the pinned commit is checked
against the fetched tree by the harness; the others are recorded as not checked.

Validation refuses what the scenario recipe refuses (credentials, token-shaped values, host paths, harness-owned and
loader/shell variables, host suffixes, unknown keys) and: an unpinned source, a version that disagrees with its
source, a run command without its placeholders, an output path that leaves ``/work/out``.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from .images import SUPPORTED_PYTHONS
from .recipe import (DANGEROUS_ENV_EXACT, DANGEROUS_ENV_PREFIXES, ENV_NAME_RE, HOST_RE, PLACEHOLDER_RE, REPOSITORY_RE,
                     RESERVED_ENV_EXACT, RESERVED_ENV_PREFIXES, SHA_RE, RecipeError, _check_text, looks_like_credential)  # fmt: skip

TARGET_DIR, OUT_DIR, TOOL_DIR = "/work/target", "/work/out", "/work/tool"
OUT_DIR_INODES = 4096
ENV_DIR, VENV_DIR, NPM_PREFIX, DIST_DIR = "/work/env", "/work/env/venv", "/work/env/npm", "/work/env/dist"
IMAGE_PYTHON = "/usr/local/bin/python3"
SCRIPT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
REL_PATH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}$")
INSTALL_ARG_RE = re.compile(r"^--[a-z][a-z0-9-]*(=[A-Za-z0-9._+-]+)?$")
# options that would let the generated install take the tool, or anything, from somewhere else
FORBIDDEN_INSTALL_ARGS = ("--prefix", "--global", "--location", "--registry", "--index-url", "--extra-index-url", "--find-links",
                          "--no-index", "--target", "--root", "--user", "--editable", "--requirement", "--constraint", "--pre",
                          "--force-reinstall", "--upgrade", "--no-deps", "--workspace", "--install-links")  # fmt: skip
SOURCE_KINDS = ("pypi", "npm", "url", "git")
ENTRY_KINDS = {"pypi": ("console_script",), "npm": ("bin",), "git": ("console_script", "python_module"), "url": ("file",)}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$")
NODE_VERSION_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$")
NPM_NAME_RE = re.compile(r"^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]{0,80}$")
HTTPS_URL_RE = re.compile(r"^https://[a-z0-9.-]+(/[A-Za-z0-9._~%+@/=-]*)?$")

LIMIT_BOUNDS: dict[str, tuple[float, float]] = {
    "memory_mb": (128, 65536),
    "cpus": (0.25, 64),
    "pids": (16, 4096),
    "wall_clock_s": (5, 4 * 3600),
    "build_wall_clock_s": (5, 4 * 3600),
    "download_budget_bytes": (1_000_000, 20_000_000_000),
    "max_requests_per_minute": (10, 100_000),
    "max_concurrent_flows": (1, 4096),
    "env_mb": (16, 65536),      # /work/env: the tool's installation and HOME
    "target_mb": (8, 8192),     # /src and /work/target, each
    "tool_mb": (8, 8192),       # /tool-src and /work/tool, each (git sources)
    "out_mb": (1, 4096),        # /work/out
    "trace_mb": (16, 8192),
    "trace_hk_mb": (4, 1024),
    "tmp_mb": (8, 8192),
    "pcap_mb": (16, 65536),
    "capture_buffer_kib": (1024, 1048576),
}  # fmt: skip
DEFAULT_LIMITS: dict[str, float] = {
    "memory_mb": 2048, "cpus": 4, "pids": 512, "wall_clock_s": 900, "build_wall_clock_s": 1800,
    "download_budget_bytes": 500_000_000, "max_requests_per_minute": 6000, "max_concurrent_flows": 256,
    "env_mb": 1024, "target_mb": 192, "tool_mb": 192, "out_mb": 64, "trace_mb": 192, "trace_hk_mb": 8, "tmp_mb": 256,
    "pcap_mb": 1024, "capture_buffer_kib": 262144,
}  # fmt: skip


@dataclass(frozen=True)
class ToolCommand:
    command: str
    provenance: dict[str, Any] | None
    inferred: bool
    adapted: str | None


@dataclass(frozen=True)
class ToolRecipe:
    tool: dict[str, Any]          # name, version, configuration, distribution, source
    runtime: dict[str, str]       # {"python": "3.11"} or {"node": "24.9.0"}
    tool_install: dict[str, Any]  # command (git only), args, provenance, inferred, adapted
    install: tuple[ToolCommand, ...]
    target: dict[str, str]        # repository, sha
    run: ToolCommand
    entry_point: dict[str, str]
    outputs: tuple[dict[str, Any], ...]
    environment: tuple[dict[str, Any], ...]
    allow_hosts: tuple[dict[str, Any], ...]
    limits: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def source_kind(self) -> str:
        return next(k for k in SOURCE_KINDS if k in self.tool["source"])

    def entry_command(self) -> str:
        """What ``{entry}`` stands for: the resolved entry point, checked before the run phase."""
        entry = self.entry_point
        if "console_script" in entry:
            return f"{VENV_DIR}/bin/{entry['console_script']}"
        if "bin" in entry:
            return f"{NPM_PREFIX}/node_modules/.bin/{entry['bin']}"
        if "python_module" in entry:
            path = f"{TOOL_DIR}/{entry['path']}" if entry.get("path") else TOOL_DIR
            return f"PYTHONPATH={path} {entry['interpreter']} -m {entry['python_module']}"
        return f"{ENV_DIR}/{entry['file']}"

    def run_command(self) -> str:
        return (self.run.command.replace("{entry}", self.entry_command()).replace("{target}", TARGET_DIR)
                .replace("{out}", OUT_DIR).replace("{source}", TOOL_DIR))  # fmt: skip

    def install_commands(self, artifact: str | None) -> tuple[list[str], list[str]]:
        """(the install of the tool itself, generated from what was fetched; the recipe's further steps)."""
        kind, args = self.source_kind, " ".join(self.tool_install.get("args", []))
        if kind == "pypi":
            generated = [f"{IMAGE_PYTHON} -m venv {VENV_DIR}", f"{VENV_DIR}/bin/python -m pip install {args} {artifact}".replace("  ", " ")]
        elif kind == "npm":
            generated = [f"npm install --prefix {NPM_PREFIX} {args} {artifact}".replace("  ", " ")]
        elif kind == "git":
            generated = [self.tool_install["command"]] if self.tool_install.get("command") else []
        else:
            generated = []
        fill = lambda text: text.replace("{source}", TOOL_DIR).replace("{artifact}", artifact or "")  # noqa: E731
        return [fill(c) for c in generated], [fill(c.command) for c in self.install]

    def _documented(self) -> list[tuple[str, dict[str, Any] | None, bool]]:
        items = [("tool_install", self.tool_install.get("provenance"), bool(self.tool_install.get("inferred")))]
        items += [(f"install[{i}]", c.provenance, c.inferred) for i, c in enumerate(self.install)]
        items.append(("run", self.run.provenance, self.run.inferred))
        items += [(f"environment.{v['name']}", v["provenance"], v["inferred"]) for v in self.environment]
        items += [(f"allow_hosts[{i}]", h["provenance"], h["inferred"]) for i, h in enumerate(self.allow_hosts)]
        return items

    def checkable_provenance(self) -> list[dict[str, Any]]:
        """Provenance that points into the tool's own source at the pinned commit: checked against the fetched tree."""
        source = self.tool["source"]
        out = []
        for where, prov, _ in self._documented():
            if prov and "git" in source and prov.get("repository") == source.get("git") and prov.get("commit") == source["commit"]:
                out.append({"where": where, **{k: prov[k] for k in ("file", "line_start", "line_end", "quote")}})
        return out

    def unchecked_provenance(self) -> list[str]:
        checked = {item["where"] for item in self.checkable_provenance()}
        return [where for where, prov, _ in self._documented() if prov and where not in checked]

    def inferred_items(self) -> list[str]:
        return [where for where, _, inferred in self._documented() if inferred]

    def adapted_items(self) -> dict[str, str]:
        items = {"tool_install": self.tool_install["adapted"]} if self.tool_install.get("adapted") else {}
        items.update({f"install[{i}]": c.adapted for i, c in enumerate(self.install) if c.adapted})
        return {**items, **({"run": self.run.adapted} if self.run.adapted else {})}


def _check_provenance(prov: Any, where: str, problems: list[str]) -> dict[str, Any] | None:
    if not isinstance(prov, dict):
        problems.append(f"{where}: provenance must be a mapping")
        return None
    quote = prov.get("quote")
    if not isinstance(quote, str) or not quote.strip():
        problems.append(f"{where}: provenance.quote is empty")
        return None
    if set(prov) == {"url", "quote"}:
        if not isinstance(prov["url"], str) or not HTTPS_URL_RE.match(prov["url"]):
            problems.append(f"{where}: provenance.url must be an https URL")
            return None
        return dict(prov)
    if set(prov) != {"repository", "commit", "file", "line_start", "line_end", "quote"}:
        problems.append(f"{where}: provenance is {{repository, commit, file, line_start, line_end, quote}} or {{url, quote}}")
        return None
    ok = True
    if not isinstance(prov["repository"], str) or not REPOSITORY_RE.match(prov["repository"]):
        problems.append(f"{where}: provenance.repository must be https://github.com/<owner>/<name>")
        ok = False
    if not isinstance(prov["commit"], str) or not SHA_RE.match(prov["commit"]):
        problems.append(f"{where}: provenance.commit must be 40 lower-case hex digits")
        ok = False
    file_ = prov["file"]
    if not isinstance(file_, str) or not file_ or file_.startswith(("/", "~")) or ".." in PurePosixPath(file_).parts or "\\" in file_:
        problems.append(f"{where}: provenance.file must be a path relative to the repository root")
        ok = False
    start, end = prov["line_start"], prov["line_end"]
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 1 for v in (start, end)) or (ok and end < start):
        problems.append(f"{where}: provenance.line_start and line_end must be positive integers, start <= end")
        ok = False
    return dict(prov) if ok else None


def _check_source(obj: Any, where: str, problems: list[str]) -> tuple[dict[str, Any] | None, bool]:
    inferred = obj.get("inferred", False)
    if not isinstance(inferred, bool):
        problems.append(f"{where}: inferred must be true or false")
        inferred = False
    if obj.get("provenance") is None:
        if not inferred:
            problems.append(f"{where}: no provenance and not marked inferred: true")
        return None, inferred
    if inferred:
        problems.append(f"{where}: has both provenance and inferred: true")
    return _check_provenance(obj["provenance"], where, problems), inferred


def package_names(tool: dict[str, Any]) -> list[str]:
    """Names under which an installer would take the tool from a registry instead of the fetched artefact."""
    source = tool.get("source") or {}
    names = [source.get("pypi"), source.get("npm"), tool.get("distribution")]
    return sorted({n for n in names if isinstance(n, str) and n})


def names_package(command: str, names: list[str]) -> str | None:
    """The package name a command spells out (``-``, ``_`` and ``.`` are the same to an installer), or None."""
    for name in names:
        pattern = r"[-_.]+".join(re.escape(part) for part in re.split(r"[-_.]+", name))
        if re.search(rf"(?<![A-Za-z0-9_.-]){pattern}(?![A-Za-z0-9_-])", command, re.IGNORECASE):
            return name
    return None


def _check_command(obj: Any, where: str, problems: list[str], extra: frozenset[str] = frozenset()) -> ToolCommand | None:
    if not isinstance(obj, dict) or set(obj) - {"command", "provenance", "inferred", "adapted"} - extra:
        problems.append(f"{where}: expected {{command, provenance | inferred, adapted?}}")
        return None
    command, adapted = obj.get("command"), obj.get("adapted")
    if not isinstance(command, str) or not command.strip():
        problems.append(f"{where}: command is empty")
        return None
    if adapted is not None and (not isinstance(adapted, str) or not adapted.strip() or obj.get("provenance") is None):
        problems.append(f"{where}: adapted is a sentence saying how the command departs from its quoted provenance")
        adapted = None
    _check_text(command, where, problems)
    prov, inferred = _check_source(obj, where, problems)
    return ToolCommand(command, prov, inferred, adapted)


def _check_tool(tool: Any, problems: list[str]) -> dict[str, Any]:
    if not isinstance(tool, dict) or set(tool) - {"name", "version", "configuration", "distribution", "source"}:
        problems.append("tool: expected {name, version, configuration?, distribution?, source}")
        return {}
    name, version, configuration, source = tool.get("name"), tool.get("version"), tool.get("configuration", "default"), tool.get("source")
    if not isinstance(name, str) or not NAME_RE.match(name):
        problems.append("tool.name must match [a-z0-9][a-z0-9._-]*")
    if not isinstance(version, str) or not VERSION_RE.match(version):
        problems.append('tool.version must be a quoted exact version such as "3.6.0" (for a git source: the commit or the project version)')
    if not isinstance(configuration, str) or not NAME_RE.match(configuration):
        problems.append("tool.configuration must match [a-z0-9][a-z0-9._-]*")
    if not isinstance(source, dict):
        problems.append("tool.source: expected one of {pypi, version}, {npm, version}, {git, commit}, {url, sha256}")
        return {}
    keys = set(source)
    if keys in ({"pypi", "version"}, {"pypi", "version", "sha256"}, {"npm", "version"}, {"npm", "version", "sha256"}):
        kind = "pypi" if "pypi" in keys else "npm"
        pattern = PYPI_NAME_RE if kind == "pypi" else NPM_NAME_RE
        if not isinstance(source[kind], str) or not pattern.match(source[kind]):
            problems.append(f"tool.source.{kind}: not a package name")
        if not isinstance(source["version"], str) or not VERSION_RE.match(source["version"]) or source["version"] != version:
            problems.append("tool.source.version must be an exact version and equal tool.version")
        if "sha256" in source and (not isinstance(source["sha256"], str) or not SHA256_RE.match(source["sha256"])):
            problems.append("tool.source.sha256 must be 64 lower-case hex digits")
    elif keys == {"commit", "git"}:
        if not isinstance(source.get("git"), str) or not REPOSITORY_RE.match(source.get("git")) or source.get("git").endswith(".git"):
            problems.append("tool.source.git must be https://github.com/<owner>/<name>")
        if not isinstance(source["commit"], str) or not SHA_RE.match(source["commit"]):
            problems.append("tool.source.commit must be the full 40 lower-case hex digits (a branch or tag is not a pin)")
    elif keys == {"url", "sha256"}:
        if not isinstance(source["url"], str) or not HTTPS_URL_RE.match(source["url"]):
            problems.append("tool.source.url must be an https URL")
        if not isinstance(source["sha256"], str) or not SHA256_RE.match(source["sha256"]):
            problems.append("tool.source.sha256 must be 64 lower-case hex digits: a release binary is pinned by its hash")
    else:
        problems.append("tool.source: expected one of {pypi, version}, {npm, version}, {git, commit}, {url, sha256}")
    registry_name = source.get("pypi") or source.get("npm")
    distribution = tool.get("distribution", registry_name)
    if not isinstance(distribution, str) or not (NPM_NAME_RE.match(distribution) or PYPI_NAME_RE.match(distribution)):
        problems.append("tool.distribution: the name the installed distribution declares (required for git and url sources)")
    elif registry_name is not None and distribution != registry_name:
        problems.append("tool.distribution must equal the registry name of the source")
    return {"name": name, "version": version, "configuration": configuration, "distribution": distribution, "source": dict(source)}


def validate(data: Any) -> ToolRecipe:
    """Return the validated tool recipe or raise :class:`RecipeError` listing every problem."""
    problems: list[str] = []
    if not isinstance(data, dict):
        raise RecipeError(["tool recipe is not a mapping"])
    known = {"schema", "kind", "tool", "runtime", "tool_install", "install", "target", "run", "outputs", "environment", "allow_hosts", "limits"}
    for key in sorted(set(data) - known):
        problems.append(f"unknown key: {key}")
    if data.get("schema") != 1:
        problems.append("schema must be 1")
    if data.get("kind") != "tool_run":
        problems.append('kind must be "tool_run"')
    tool = _check_tool(data.get("tool"), problems)

    runtime = data.get("runtime")
    if not isinstance(runtime, dict) or len(runtime) != 1 or set(runtime) - {"python", "node"}:
        problems.append('runtime: exactly one of {python: "3.x"} and {node: "<exact version>"}')
        runtime = {}
    elif "python" in runtime and runtime["python"] not in SUPPORTED_PYTHONS:
        problems.append(f"runtime.python must be one of {', '.join(SUPPORTED_PYTHONS)} (quoted)")
    elif "node" in runtime and (not isinstance(runtime["node"], str) or not NODE_VERSION_RE.match(runtime["node"])):
        problems.append('runtime.node must be the exact Node version of the locked image, quoted, such as "24.9.0"')

    source = tool.get("source") or {}
    source_kind = next((k for k in SOURCE_KINDS if k in source), None)
    names = package_names(tool)

    def check_install_text(command: str, where: str) -> None:
        if "{target}" in command or "{entry}" in command or "{out}" in command:
            problems.append(f"{where}: the target, the output directory and the entry point belong to the run phase")
        named = names_package(command, names)
        if named and "{artifact}" not in command and "{source}" not in command:
            problems.append(f"{where}: names the tool's package {named!r}: the tool is installed from the fetched artefact "
                            "({artifact}) or tree ({source}), never by name")  # fmt: skip
        if "{artifact}" in command and source_kind == "git":
            problems.append(f"{where}: a git source has no {{artifact}}; use {{source}}")
        if "{source}" in command and source_kind != "git":
            problems.append(f"{where}: only a git source has a {{source}} tree; use {{artifact}}")

    tool_install: dict[str, Any] = {}
    raw = data.get("tool_install")
    if not isinstance(raw, dict) or set(raw) - {"command", "args", "provenance", "inferred", "adapted"}:
        problems.append("tool_install: expected {provenance | inferred, adapted?, args?, command? (git sources only)}")
    else:
        prov, inferred = _check_source(raw, "tool_install", problems)
        tool_install = {"provenance": prov, "inferred": inferred}
        if raw.get("adapted") is not None:
            if not isinstance(raw["adapted"], str) or not raw["adapted"].strip() or prov is None:
                problems.append("tool_install: adapted is a sentence saying how the install departs from its quoted provenance")
            else:
                tool_install["adapted"] = raw["adapted"]
        args = raw.get("args", [])
        if not isinstance(args, list) or (args and source_kind not in ("pypi", "npm")):
            problems.append("tool_install.args: a list of options, for pypi and npm sources")
        else:
            for arg in args:
                if not isinstance(arg, str) or not INSTALL_ARG_RE.match(arg) or arg.split("=")[0] in FORBIDDEN_INSTALL_ARGS:
                    problems.append(f"tool_install.args: {arg!r} is not an option of the form --name or --name=value, or it "
                                    "would change where the tool is taken from or put")  # fmt: skip
            tool_install["args"] = [a for a in args if isinstance(a, str)]
        command = raw.get("command")
        if command is not None:
            if source_kind != "git":
                problems.append("tool_install.command: the harness generates the install of a pypi, npm or url source from the "
                                "fetched artefact; only a git source has a command")  # fmt: skip
            elif not isinstance(command, str) or not command.strip() or "{source}" not in command:
                problems.append("tool_install.command: the documented install command, run on the fetched tree: it names {source}")
            else:
                _check_text(command, "tool_install.command", problems)
                check_install_text(command, "tool_install.command")
                tool_install["command"] = command

    install: list[ToolCommand] = []
    if not isinstance(data.get("install", []), list):
        problems.append("install must be a list")
    else:
        for i, item in enumerate(data.get("install", [])):
            cmd = _check_command(item, f"install[{i}]", problems)
            if cmd:
                check_install_text(cmd.command, f"install[{i}]")
                install.append(cmd)

    target = data.get("target")
    if not isinstance(target, dict) or set(target) != {"repository", "sha"}:
        problems.append("target: expected {repository, sha}")
        target = {}
    else:
        if not isinstance(target["repository"], str) or not REPOSITORY_RE.match(target["repository"]) or target["repository"].endswith(".git"):
            problems.append("target.repository must be https://github.com/<owner>/<name>")
        if not isinstance(target["sha"], str) or not SHA_RE.match(target["sha"]):
            problems.append("target.sha must be the full 40 lower-case hex digits of the frozen commit")

    run = _check_command(data.get("run"), "run", problems, extra=frozenset({"entry_point"}))
    if run and ("{target}" not in run.command or "{out}" not in run.command):
        problems.append("run: the command must name the repository as {target} and write under {out}")
    if run and (not run.command.lstrip().startswith("{entry}") or run.command.count("{entry}") != 1 or "{artifact}" in run.command):
        problems.append("run: the command starts with {entry}, the entry point the harness resolves and checks, and names it once")
    entry_point: dict[str, str] = {}
    raw_entry = data["run"].get("entry_point") if isinstance(data.get("run"), dict) else None
    allowed = ENTRY_KINDS.get(source_kind or "", ())
    kinds = [k for k in ("console_script", "bin", "python_module", "file") if isinstance(raw_entry, dict) and k in raw_entry]
    if not isinstance(raw_entry, dict) or len(kinds) != 1 or kinds[0] not in allowed or any(not isinstance(v, str) for v in raw_entry.values()):
        problems.append(f"run.entry_point: one of {', '.join(allowed) or 'console_script, bin, python_module, file'} for this source")
    else:
        kind = kinds[0]
        extra_keys = set(raw_entry) - {kind} - ({"path", "interpreter"} if kind == "python_module" else set())
        pattern = MODULE_RE if kind == "python_module" else REL_PATH_RE if kind == "file" else SCRIPT_NAME_RE
        if extra_keys or not pattern.match(raw_entry[kind]) or ".." in raw_entry[kind].split("/"):
            problems.append(f"run.entry_point: {kind} is malformed, or there are unknown keys")
        elif kind == "python_module":
            path, interpreter = raw_entry.get("path", ""), raw_entry.get("interpreter", IMAGE_PYTHON)
            if (path and (not REL_PATH_RE.match(path) or ".." in path.split("/"))) or interpreter not in (IMAGE_PYTHON, f"{VENV_DIR}/bin/python"):
                problems.append(f"run.entry_point: path is relative to the tool's tree; interpreter is {IMAGE_PYTHON} or {VENV_DIR}/bin/python")
            else:
                entry_point = {"python_module": raw_entry[kind], "path": path, "interpreter": interpreter}
        else:
            entry_point = {kind: raw_entry[kind]}
        if kind == "console_script" and source_kind == "git" and not tool_install.get("command"):
            problems.append("run.entry_point: a console script of a git source needs tool_install.command to install it")

    outputs: list[dict[str, Any]] = []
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
            if key != "cpus" and float(value) != int(value):
                problems.append(f"limits.{key}: must be a whole number")
                continue
            limits[key] = value
    outputs_raw = data.get("outputs")
    if not isinstance(outputs_raw, list) or not outputs_raw:
        problems.append("outputs: list at least one file or directory under {out}, as {path, max_mb} or {dir, max_files, max_mb}")
    else:
        for i, item in enumerate(outputs_raw):
            where = f"outputs[{i}]"
            if not isinstance(item, dict):
                problems.append(f"{where}: expected {{path, max_mb}} or {{dir, max_files, max_mb}}")
                continue
            keys = set(item)
            if keys == {"path", "max_mb"}:
                path, cap = item["path"], item["max_mb"]
                parts = PurePosixPath(path).parts if isinstance(path, str) else ()
                if not parts or path.startswith(("/", "~")) or ".." in parts or "\\" in path or path != str(PurePosixPath(path)):
                    problems.append(f"{where}: path must be a plain relative path under the output directory")
                    continue
                if isinstance(cap, bool) or not isinstance(cap, int) or not 1 <= cap <= limits["out_mb"]:
                    problems.append(f"{where}: max_mb must be a whole number between 1 and limits.out_mb ({int(limits['out_mb'])})")
                    continue
                cur_p = PurePosixPath(path)
                overlap = False
                for j, prev in enumerate(outputs):
                    prev_str = prev.get("path") or prev["dir"]
                    prev_p = PurePosixPath(prev_str)
                    if cur_p == prev_p:
                        problems.append(f"{where}: listed twice")
                        overlap = True
                        break
                    if cur_p.is_relative_to(prev_p):
                        problems.append(f"{where}: '{cur_p}' overlaps with ancestor output outputs[{j}] '{prev_str}'")
                        overlap = True
                        break
                    if prev_p.is_relative_to(cur_p):
                        problems.append(f"{where}: '{cur_p}' overlaps with descendant output outputs[{j}] '{prev_str}'")
                        overlap = True
                        break
                if overlap:
                    continue
                outputs.append({"path": path, "max_mb": cap})
            elif keys == {"dir", "max_files", "max_mb"}:
                dir_path, max_files, cap = item["dir"], item["max_files"], item["max_mb"]
                parts = PurePosixPath(dir_path).parts if isinstance(dir_path, str) else ()
                if not parts or dir_path.startswith(("/", "~")) or ".." in parts or "\\" in dir_path or dir_path != str(PurePosixPath(dir_path)):
                    problems.append(f"{where}: dir must be a plain relative path under the output directory")
                    continue
                if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
                    problems.append(f"{where}: max_files must be a positive integer")
                    continue
                if max_files > OUT_DIR_INODES:
                    problems.append(f"{where}: max_files must be between 1 and {OUT_DIR_INODES} (output volume inode limit)")
                    continue
                if isinstance(cap, bool) or not isinstance(cap, int) or not 1 <= cap <= limits["out_mb"]:
                    problems.append(f"{where}: max_mb must be a whole number between 1 and limits.out_mb ({int(limits['out_mb'])})")
                    continue
                cur_p = PurePosixPath(dir_path)
                overlap = False
                for j, prev in enumerate(outputs):
                    prev_str = prev.get("path") or prev["dir"]
                    prev_p = PurePosixPath(prev_str)
                    if cur_p == prev_p:
                        problems.append(f"{where}: listed twice")
                        overlap = True
                        break
                    if cur_p.is_relative_to(prev_p):
                        problems.append(f"{where}: '{cur_p}' overlaps with ancestor output outputs[{j}] '{prev_str}'")
                        overlap = True
                        break
                    if prev_p.is_relative_to(cur_p):
                        problems.append(f"{where}: '{cur_p}' overlaps with descendant output outputs[{j}] '{prev_str}'")
                        overlap = True
                        break
                if overlap:
                    continue
                outputs.append({"dir": dir_path, "max_files": max_files, "max_mb": cap})
            else:
                problems.append(f"{where}: expected {{path, max_mb}} or {{dir, max_files, max_mb}}")
                continue

    environment: list[dict[str, Any]] = []
    env_raw = data.get("environment", {})
    if not isinstance(env_raw, dict):
        problems.append("environment must be a mapping of name to {value, provenance | inferred}")
    else:
        for name, item in env_raw.items():
            where = f"environment.{name}"
            if not isinstance(name, str) or not ENV_NAME_RE.match(name):
                problems.append(f"{where}: not a valid variable name")
            elif name in RESERVED_ENV_EXACT or name.startswith(RESERVED_ENV_PREFIXES):
                problems.append(f"{where}: this variable is set by the harness and cannot be set by a recipe")
            elif name in DANGEROUS_ENV_EXACT or name.startswith(DANGEROUS_ENV_PREFIXES):
                problems.append(f"{where}: loader, shell-start-up and command-resolution variables are refused")
            elif not isinstance(item, dict) or set(item) - {"value", "provenance", "inferred"} or not isinstance(item.get("value"), str):
                problems.append(f"{where}: expected {{value: <string>, provenance | inferred}}")
            else:
                if looks_like_credential(name) and not PLACEHOLDER_RE.match(item["value"]):
                    problems.append(f"{where}: credential-looking variable with a non-placeholder value")
                _check_text(item["value"], where, problems)
                prov, inferred = _check_source(item, where, problems)
                environment.append({"name": name, "value": item["value"], "provenance": prov, "inferred": inferred})

    allow_hosts: list[dict[str, Any]] = []
    hosts_raw = data.get("allow_hosts", [])
    if not isinstance(hosts_raw, list):
        problems.append("allow_hosts must be a list")
    else:
        for i, item in enumerate(hosts_raw):
            where = f"allow_hosts[{i}]"
            if isinstance(item, dict) and "suffix" in item:
                problems.append(f"{where}: a recipe adds exact names only; suffix matching is reserved to the harness's built-in list")
            elif not isinstance(item, dict) or set(item) - {"host", "provenance", "inferred"}:
                problems.append(f"{where}: expected {{host, provenance | inferred}}")
            elif (not isinstance(item.get("host"), str) or not HOST_RE.match(item["host"]) or item["host"] == "localhost"
                  or item["host"].endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa"))):  # fmt: skip
                problems.append(f"{where}: host must be a public DNS name (lower case, no IP literal, no wildcard, no port)")
            else:
                prov, inferred = _check_source(item, where, problems)
                allow_hosts.append({"host": item["host"], "provenance": prov, "inferred": inferred})

    if problems or run is None:
        raise RecipeError(problems or ["run is missing"])
    return ToolRecipe(
        tool=tool, runtime=dict(runtime), tool_install=tool_install, install=tuple(install), target=dict(target), run=run,
        entry_point=entry_point, outputs=tuple(outputs),
        environment=tuple(environment), allow_hosts=tuple(allow_hosts),
        limits={k: (v if k == "cpus" else int(v)) for k, v in limits.items()},
    )  # fmt: skip


def load(path: str | Path) -> ToolRecipe:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        data = json.loads(text)
    else:
        import yaml  # only YAML recipes need PyYAML

        data = yaml.safe_load(text)
    return validate(data)
