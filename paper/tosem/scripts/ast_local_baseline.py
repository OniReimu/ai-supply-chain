#!/usr/bin/env python3
"""Lightweight deterministic Python AST baseline for Hugging Face AIBOM extraction.

Implements the five engineering recommendations from Section 5 (Discussion) of the
TOSEM paper without LLMs, network access, or code execution:
  1. Code-only AST parsing of tracked .py files and .ipynb code cells (no Markdown/comments)
     with strict canonical Hub `namespace/name` validation and local-path rejection.
  2. Direct emission of the resolved identity at each detected loading call.
  3. Deterministic intra-file value resolution (direct literals, local variables,
     module-level constants, class attributes, fixed dicts/lists/tuples, constant string
     concatenation / f-strings / .format / % / os.path.join, and finite-domain dict lookups),
     while explicitly excluding replaceable external/CLI/env/parameter inputs.
  4. Dataset support (`load_dataset`) and `repo_type` inspection on `hf_hub_download`,
     `snapshot_download`, and `hf_hub_url`.
  5. Separate tracking of undetermined loading sites and any replaceable defaults they carry,
     without polluting the strict determined AIBOM output.

Usage:
    python3 paper/tosem/scripts/ast_local_baseline.py [--analysis-dir PATH] [--out-json PATH]
    python3 paper/tosem/scripts/ast_local_baseline.py --repo-dir PATH
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import math
import random
import re
import time
import tokenize
import warnings
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from urllib.parse import unquote

# ---------------------------------------------------------------------------
# 1. Fixed loading signature catalogue & Hub identity canonicalization
# ---------------------------------------------------------------------------

# Core Hugging Face Hub entry points (same four sinks as the study screener).
CORE_SINKS = {
    "from_pretrained",
    "load_dataset",
    "hf_hub_download",
    "snapshot_download",
}

# Additional standard Hugging Face Hub library entry points from the study's
# screening catalogue (extract_candidates.py), paired with their required library
# import and argument extraction conventions.
# Format: (library, call_suffix, kind_mode, pos_index, kw_names, require_hf_prefix, strict_receiver)
LIBRARY_SIGNATURES = [
    ("transformers", "pipeline", "model", 1, ("model",), False, False),
    ("optimum", "pipeline", "model", 1, ("model",), False, False),
    ("sentence_transformers", "SentenceTransformer", "model", 0, ("model_name_or_path", "model_name"), False, False),
    ("sentence_transformers", "CrossEncoder", "model", 0, ("model_name", "model_name_or_path"), False, False),
    ("speechbrain", "from_hparams", "model", 0, ("source",), False, False),
    ("huggingface_hub", "from_pretrained_keras", "model", 0, ("pretrained_model_name_or_path", "repo_id"), False, False),
    ("huggingface_hub", "from_pretrained_fastai", "model", 0, ("repo_id",), False, False),
    ("huggingface_hub", "hf_hub_url", "repo_type", 0, ("repo_id",), False, False),
    ("huggingface_sb3", "load_from_hub", "model", 0, ("repo_id",), False, False),
    ("pythae", "load_from_hf_hub", "model", 0, ("repo_id",), False, False),
    ("smolagents", "InferenceClientModel", "model", 0, ("model_id",), False, False),
    ("smolagents", "TransformersModel", "model", 0, ("model_id",), False, False),
    ("timm", "create_model", "model", 0, ("model_name",), True, False),
    ("open_clip", "create_model_and_transforms", "model", 0, ("model_name",), True, False),
    ("open_clip", "get_tokenizer", "model", 0, ("model_name",), True, False),
    ("bertopic", "load", "model", 0, ("path",), False, True),
    ("spacy", "load", "model", 0, ("name",), False, True),
    ("flair", "load", "model", 0, ("model_path",), False, True),
]

CORE_ARG_SPEC = {
    "from_pretrained": (
        "model",
        0,
        (
            "pretrained_model_name_or_path",
            "pretrained_model_name",
            "model_id",
            "model_name_or_path",
            "model_name",
            "repo_id",
            "name_or_path",
            "pretrained_path",
        ),
    ),
    "load_dataset": ("dataset", 0, ("path",)),
    "hf_hub_download": ("repo_type", 0, ("repo_id",)),
    "snapshot_download": ("repo_type", 0, ("repo_id",)),
}

# Canonical Hub identifier rules (matching experiments/EXP-2026-005/generators/local/adapt.py
# and build_manifest.py: canonical requires namespace/name).
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
BARE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
HF_PREFIXES = ("hf://", "https://huggingface.co/", "http://huggingface.co/", "huggingface.co/")
HF_TIMM_PREFIXES = ("hf-hub:", "hf_hub:")
NON_HUB_SCHEMES = ("http://", "https://", "file://", "s3://", "gs://", "ftp://", "git://", "ssh://")
FILE_EXTENSIONS = frozenset({
    ".py", ".pyc", ".pyi", ".ipynb",
    ".pt", ".pth", ".ckpt", ".bin", ".safetensors", ".onnx", ".gguf", ".ggml", ".pb", ".tflite",
    ".json", ".jsonl", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".csv", ".tsv", ".parquet", ".arrow", ".feather", ".orc", ".avro",
    ".txt", ".md", ".rst", ".log", ".sh", ".bash", ".bat", ".ps1",
    ".pkl", ".pickle", ".joblib", ".h5", ".hdf5", ".npz", ".npy", ".mat",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".svg", ".webp", ".tiff",
    ".wav", ".mp3", ".flac", ".ogg", ".mp4", ".avi", ".mov", ".mkv",
    ".pdf", ".html", ".htm", ".xml", ".css", ".js", ".ts",
    ".db", ".sqlite", ".sqlite3", ".so", ".dll", ".dylib", ".exe", ".o", ".a",
})

DENIED_ROOTS = frozenset({".git", ".codex", ".agents", ".agent", ".gemini", ".claude"})
DENIED_BASENAMES = frozenset({"AGENTS.md", "GEMINI.md", "CLAUDE.md", "SKILL.md"})

MAX_SET_SIZE = 20


# ---------------------------------------------------------------------------
# 2. Abstract value domain for intra-file deterministic resolution
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Val:
    """Abstract string value: fixed finite set, replaceable external input, or unknown."""
    kind: str  # "fixed" | "replaceable" | "unknown"
    values: frozenset[str] = frozenset()
    source: str = ""  # e.g. "literal", "local", "constant", "cli", "env", "param", "dict_lookup"

    @staticmethod
    def fixed(values: set[str] | frozenset[str] | list[str], source: str = "fixed") -> Val:
        fs = frozenset(values)
        if not fs or len(fs) > MAX_SET_SIZE:
            return Val("unknown")
        return Val("fixed", fs, source)

    @staticmethod
    def replaceable(defaults: set[str] | frozenset[str] = frozenset(), source: str = "external") -> Val:
        fs = frozenset(defaults) if len(defaults) <= MAX_SET_SIZE else frozenset()
        return Val("replaceable", fs, source)

    @staticmethod
    def unknown() -> Val:
        return UNKNOWN


UNKNOWN = Val("unknown")


def merge_vals(a: Val, b: Val) -> Val:
    """Join two values across control-flow branches."""
    if a.kind == "fixed" and b.kind == "fixed":
        union = a.values | b.values
        if len(union) <= MAX_SET_SIZE:
            return Val("fixed", union, a.source or b.source)
        return UNKNOWN
    if a.kind == "replaceable" or b.kind == "replaceable":
        defs = (a.values if a.kind in {"fixed", "replaceable"} else frozenset()) | (
            b.values if b.kind in {"fixed", "replaceable"} else frozenset()
        )
        return Val.replaceable(defs, a.source if a.kind == "replaceable" else b.source)
    return UNKNOWN


@dataclass
class TrackedDict:
    entries: dict[str, Val] = field(default_factory=dict)
    complete: bool = True  # False if unknown keys/spreads were added


@dataclass
class TrackedSeq:
    items: list[Val] = field(default_factory=list)
    complete: bool = True


@dataclass
class TrackedObj:
    cls_name: str | None = None
    attrs: dict[str, Val] = field(default_factory=dict)
    replaceable: bool = False


@dataclass
class ClassInfo:
    name: str
    is_dataclass: bool = False
    class_attrs: dict[str, Val] = field(default_factory=dict)
    init_attrs: dict[str, Val] = field(default_factory=dict)
    init_params: list[tuple[str, Val]] = field(default_factory=list)


@dataclass
class Env:
    vals: dict[str, Val] = field(default_factory=dict)
    dicts: dict[str, TrackedDict] = field(default_factory=dict)
    seqs: dict[str, TrackedSeq] = field(default_factory=dict)
    objs: dict[str, TrackedObj] = field(default_factory=dict)
    self_attrs: dict[str, Val] = field(default_factory=dict)
    cli_args: dict[str, Val] = field(default_factory=dict)  # arg attr name -> Replaceable(default)

    def copy(self) -> Env:
        return Env(
            vals=dict(self.vals),
            dicts={k: TrackedDict(dict(v.entries), v.complete) for k, v in self.dicts.items()},
            seqs={k: TrackedSeq(list(v.items), v.complete) for k, v in self.seqs.items()},
            objs={k: TrackedObj(v.cls_name, dict(v.attrs), v.replaceable) for k, v in self.objs.items()},
            self_attrs=dict(self.self_attrs),
            cli_args=dict(self.cli_args),
        )


def merge_envs(a: Env, b: Env) -> Env:
    out = a.copy()
    for k in set(a.vals) | set(b.vals):
        if k in a.vals and k in b.vals:
            out.vals[k] = merge_vals(a.vals[k], b.vals[k])
        elif k in b.vals:
            out.vals[k] = b.vals[k]
    for k in set(a.self_attrs) | set(b.self_attrs):
        if k in a.self_attrs and k in b.self_attrs:
            out.self_attrs[k] = merge_vals(a.self_attrs[k], b.self_attrs[k])
        elif k in b.self_attrs:
            out.self_attrs[k] = b.self_attrs[k]
    for k in set(a.dicts) | set(b.dicts):
        if k in a.dicts and k in b.dicts:
            entries = {}
            for dk in set(a.dicts[k].entries) | set(b.dicts[k].entries):
                if dk in a.dicts[k].entries and dk in b.dicts[k].entries:
                    entries[dk] = merge_vals(a.dicts[k].entries[dk], b.dicts[k].entries[dk])
                else:
                    entries[dk] = a.dicts[k].entries.get(dk) or b.dicts[k].entries[dk]
            out.dicts[k] = TrackedDict(entries, a.dicts[k].complete and b.dicts[k].complete)
        elif k in b.dicts:
            out.dicts[k] = TrackedDict(dict(b.dicts[k].entries), b.dicts[k].complete)
    for k in set(a.seqs) | set(b.seqs):
        if k in b.seqs and k not in a.seqs:
            out.seqs[k] = TrackedSeq(list(b.seqs[k].items), b.seqs[k].complete)
    for k in set(a.cli_args) | set(b.cli_args):
        if k in b.cli_args and k not in a.cli_args:
            out.cli_args[k] = b.cli_args[k]
    return out


# ---------------------------------------------------------------------------
# 3. Canonicalization & Hub ID validation
# ---------------------------------------------------------------------------

def canonicalize_candidate(
    raw: str,
    rel_type: str,
    *,
    repo_root: Path | None = None,
    file_rel: str | None = None,
    require_hf_prefix: bool = False,
) -> tuple[str, str | None, str | None, str]:
    """Validate and canonicalize a candidate string.

    Returns (status, rel_type, canonical_id, detail):
      - status == "canonical": valid Hub `namespace/name` identity
      - status == "bare": bare name without namespace (potential legacy alias)
      - status == "rejected": local path, non-Hub URL, filename, template, or malformed
    """
    s = unquote(raw).strip()
    if not s or any(ch.isspace() for ch in s):
        return "rejected", rel_type, None, "empty_or_whitespace"

    # Optional timm/open_clip `hf-hub:` prefix handling.
    had_hf_prefix = False
    for p in HF_TIMM_PREFIXES:
        if s.startswith(p):
            s = s[len(p):]
            had_hf_prefix = True
            break
    if require_hf_prefix and not had_hf_prefix:
        return "rejected", rel_type, None, "missing_hf_hub_prefix"

    # Strip official HF Hub prefixes (matching adapt.py).
    had_url_prefix = False
    for p in HF_PREFIXES:
        if s.startswith(p):
            s = s[len(p):]
            had_url_prefix = True
            break

    # Reject non-HF URLs and obvious local paths.
    if s.startswith(NON_HUB_SCHEMES) or s.startswith(("/", "./", "../", "~")) or "\\" in s:
        return "rejected", rel_type, None, "url_or_path_prefix"
    if any(tok in s for tok in ("{", "}", "$", "%s", "%d", "*", "?", "#")):
        return "rejected", rel_type, None, "template_or_glob"

    # Handle HF Hub URL path prefixes (datasets/, models/, tree/blob/resolve).
    if s.startswith("datasets/"):
        s = s[len("datasets/"):]
        rel_type = "dataset"
    elif s.startswith("models/"):
        s = s[len("models/"):]
    elif s.startswith("spaces/"):
        return "rejected", rel_type, None, "hub_space"

    m = re.match(r"^([^/]+/[^/]+)/(?:tree|blob|resolve)/([^/]+)", s)
    if m:
        s = m.group(1)

    # Reject trailing slash (directory reference).
    if s.endswith("/"):
        return "rejected", rel_type, None, "trailing_slash"

    # Reject strings that exist as a local file or directory inside the repository tree.
    if not had_url_prefix and not had_hf_prefix and repo_root is not None:
        try:
            if (repo_root / s).exists():
                return "rejected", rel_type, None, "local_repo_path"
            if file_rel:
                base_file = file_rel.split("#", 1)[0]
                parent = (repo_root / base_file).parent
                if (parent / s).exists():
                    return "rejected", rel_type, None, "local_relative_path"
        except OSError:
            pass

    if s.count("/") == 1:
        if not ID_RE.match(s):
            return "rejected", rel_type, None, "invalid_chars"
        _, tail = s.split("/", 1)
        lower_tail = tail.lower()
        if any(lower_tail.endswith(ext) for ext in FILE_EXTENSIONS):
            return "rejected", rel_type, None, "file_extension"
        return "canonical", rel_type, s, "ok"

    if "/" not in s and BARE_RE.match(s):
        lower_s = s.lower()
        if any(lower_s.endswith(ext) for ext in FILE_EXTENSIONS):
            return "rejected", rel_type, None, "file_extension"
        return "bare", rel_type, s, "bare_name"

    return "rejected", rel_type, None, "non_canonical_segments"


# ---------------------------------------------------------------------------
# 4. Single-file / notebook AST analyzer
# ---------------------------------------------------------------------------

def dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return dotted_name(node.func)
    return ""


def strip_notebook_magics(src: str) -> str:
    """Replace IPython line/cell magics and shell escapes with comments, keeping line numbers."""
    lines = src.splitlines(keepends=True)
    if lines and lines[0].lstrip().startswith("%%"):
        return "\n" * len(lines)
    out = []
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith(("%", "!")):
            out.append("# " + line)
        else:
            out.append(line)
    return "".join(out)


def collect_imports(trees: list[ast.Module]) -> tuple[dict[str, str], set[str]]:
    aliases: dict[str, str] = {}
    libraries: set[str] = set()
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    top = item.name.split(".")[0]
                    libraries.add(top)
                    aliases[item.asname or top] = item.name if item.asname else top
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                libraries.add(top)
                for item in node.names:
                    if item.name != "*":
                        aliases[item.asname or item.name] = f"{node.module}.{item.name}"
    return aliases, libraries


def resolve_dotted(name: str, aliases: dict[str, str]) -> str:
    if not name:
        return ""
    parts = name.split(".")
    return ".".join([aliases.get(parts[0], parts[0]), *parts[1:]])


@dataclass
class SiteFinding:
    file: str
    line: int
    end_line: int
    callee: str
    call_text: str
    rel_type: str  # "model" | "dataset" | "unknown"
    status: str  # "determined" | "undetermined" | "dropped_bare" | "rejected_path"
    identities: list[str] = field(default_factory=list)
    replaceable_defaults: list[str] = field(default_factory=list)
    bare_names: list[str] = field(default_factory=list)
    source_kind: str = ""
    via_wrapper: bool = False


class FileAnalyzer:
    def __init__(
        self,
        file_rel: str,
        units: list[tuple[str, str, ast.Module]],
        repo_root: Path | None = None,
    ) -> None:
        self.file_rel = file_rel
        self.units = units  # [(address, source_text, ast_module)]
        self.repo_root = repo_root
        self.aliases, self.libraries = collect_imports([u[2] for u in units])
        self.local_defs: set[str] = set()
        self.classes: dict[str, ClassInfo] = {}
        self.findings: list[SiteFinding] = []
        # For optional 1-hop intrafile wrapper sensitivity analysis:
        # func_name -> list of (param_index, param_name, rel_type_mode, callee, line, call_text, require_hf_prefix)
        self.wrapper_defs: dict[str, list[dict]] = defaultdict(list)
        self.wrapper_calls: dict[str, list[tuple[str, int, list[Val], dict[str, Val]]]] = defaultdict(list)
        self.wrapper_findings: list[SiteFinding] = []
        self._current_addr = file_rel
        self._current_src = ""
        self._current_class: str | None = None
        self._current_func: str | None = None
        self._current_func_params: list[str] = []

    def analyze(self) -> None:
        # Pass 1: collect top-level defs, class definitions, module constants, and CLI args.
        module_env = Env()
        for addr, src, tree in self.units:
            self._current_addr = addr
            self._current_src = src
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.local_defs.add(stmt.name)
                elif isinstance(stmt, ast.ClassDef):
                    self._collect_class(stmt, module_env)
            # Pre-scan module-level assignments so functions defined above constants see them.
            self._prescan_module_stmts(tree.body, module_env)

        # Pass 2: execute module statements and function/method bodies sequentially.
        run_env = module_env.copy()
        for addr, src, tree in self.units:
            self._current_addr = addr
            self._current_src = src
            self._exec_block(tree.body, run_env, module_env, in_func=False)

        # Optional 1-hop intrafile wrapper resolution (kept separate from strict findings).
        self._resolve_intrafile_wrappers()

    # ---- Pass 1 helpers ----

    def _is_dataclass(self, cls: ast.ClassDef) -> bool:
        for dec in cls.decorator_list:
            dn = resolve_dotted(dotted_name(dec), self.aliases)
            if dn == "dataclass" or dn.endswith(".dataclass"):
                return True
        return False

    def _collect_class(self, cls: ast.ClassDef, module_env: Env) -> None:
        info = ClassInfo(name=cls.name, is_dataclass=self._is_dataclass(cls))
        self.classes[cls.name] = info
        cls_env = module_env.copy()
        for stmt in cls.body:
            if isinstance(stmt, ast.Assign):
                val = self._eval_expr(stmt.value, cls_env)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        info.class_attrs[tgt.id] = val
                        cls_env.vals[tgt.id] = val
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                val = self._eval_dataclass_field(stmt.value, cls_env) if info.is_dataclass else self._eval_expr(stmt.value, cls_env)
                info.class_attrs[stmt.target.id] = val
                cls_env.vals[stmt.target.id] = val
        # Inspect __init__ for self.attr assignments.
        for stmt in cls.body:
            if isinstance(stmt, ast.FunctionDef) and stmt.name == "__init__":
                init_env = module_env.copy()
                params = self._bind_params(stmt.args, init_env, skip_first=True)
                info.init_params = params
                self._prescan_init(stmt.body, init_env, info)

    def _eval_dataclass_field(self, node: ast.AST, env: Env) -> Val:
        if isinstance(node, ast.Call):
            dn = resolve_dotted(dotted_name(node.func), self.aliases)
            if dn == "field" or dn.endswith(".field"):
                for kw in node.keywords:
                    if kw.arg == "default":
                        return self._eval_expr(kw.value, env)
                return UNKNOWN
        return self._eval_expr(node, env)

    def _prescan_init(self, stmts: list[ast.stmt], env: Env, info: ClassInfo) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.Assign):
                val = self._eval_expr(stmt.value, env)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        env.vals[tgt.id] = val
                    elif (
                        isinstance(tgt, ast.Attribute)
                        and isinstance(tgt.value, ast.Name)
                        and tgt.value.id == "self"
                    ):
                        prev = info.init_attrs.get(tgt.attr)
                        info.init_attrs[tgt.attr] = merge_vals(prev, val) if prev else val
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                val = self._eval_expr(stmt.value, env)
                if (
                    isinstance(stmt.target, ast.Attribute)
                    and isinstance(stmt.target.value, ast.Name)
                    and stmt.target.value.id == "self"
                ):
                    prev = info.init_attrs.get(stmt.target.attr)
                    info.init_attrs[stmt.target.attr] = merge_vals(prev, val) if prev else val

    def _prescan_module_stmts(self, stmts: list[ast.stmt], env: Env) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                self._handle_assign(stmt, env, record_calls=False)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                self._maybe_record_cli_arg(stmt.value, env)
            elif isinstance(stmt, ast.If):
                # Do not treat `if __name__ == "__main__":` variables as globally fixed
                # constants for unrelated functions; Pass 2 still runs the main block.
                if not self._is_main_guard(stmt):
                    env_t = env.copy()
                    env_f = env.copy()
                    self._prescan_module_stmts(stmt.body, env_t)
                    if stmt.orelse:
                        self._prescan_module_stmts(stmt.orelse, env_f)
                        merged = merge_envs(env_t, env_f)
                        env.vals = merged.vals
                        env.dicts = merged.dicts
                        env.seqs = merged.seqs
                        env.cli_args = merged.cli_args

    @staticmethod
    def _is_main_guard(stmt: ast.If) -> bool:
        test = stmt.test
        if (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and test.left.id == "__name__"
            and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value == "__main__"
        ):
            return True
        return False

    # ---- Pass 2 execution ----

    def _bind_params(self, args: ast.arguments, env: Env, *, skip_first: bool = False) -> list[tuple[str, Val]]:
        pos_args = list(args.posonlyargs) + list(args.args)
        defaults = [None] * (len(pos_args) - len(args.defaults)) + list(args.defaults)
        bound: list[tuple[str, Val]] = []
        for idx, (arg, default_node) in enumerate(zip(pos_args, defaults)):
            if skip_first and idx == 0 and arg.arg in {"self", "cls"}:
                continue
            dval = self._eval_expr(default_node, env) if default_node is not None else UNKNOWN
            pval = Val.replaceable(dval.values if dval.kind in {"fixed", "replaceable"} else frozenset(), source="param")
            env.vals[arg.arg] = pval
            bound.append((arg.arg, pval))
        for arg, default_node in zip(args.kwonlyargs, args.kw_defaults):
            dval = self._eval_expr(default_node, env) if default_node is not None else UNKNOWN
            pval = Val.replaceable(dval.values if dval.kind in {"fixed", "replaceable"} else frozenset(), source="param")
            env.vals[arg.arg] = pval
            bound.append((arg.arg, pval))
        if args.vararg:
            env.vals[args.vararg.arg] = Val.replaceable(source="param")
        if args.kwarg:
            env.vals[args.kwarg.arg] = Val.replaceable(source="param")
        return bound

    def _exec_block(self, stmts: list[ast.stmt], env: Env, module_env: Env, *, in_func: bool) -> None:
        for stmt in stmts:
            self._exec_stmt(stmt, env, module_env, in_func=in_func)

    def _exec_stmt(self, stmt: ast.stmt, env: Env, module_env: Env, *, in_func: bool) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Visit decorators (rarely contain loading calls, e.g. @click.option).
            for dec in stmt.decorator_list:
                self._visit_expr_calls(dec, env)
            # Analyze function body in its own local scope inheriting module_env.
            prev_func = self._current_func
            prev_params = self._current_func_params
            fn_env = module_env.copy() if not in_func else env.copy()
            skip_first = self._current_class is not None
            bound = self._bind_params(stmt.args, fn_env, skip_first=skip_first)
            self._current_func = stmt.name if not self._current_class else f"{self._current_class}.{stmt.name}"
            self._current_func_params = [name for name, _ in bound]
            if self._current_class and self._current_class in self.classes:
                info = self.classes[self._current_class]
                # Populate initial self_attrs for methods.
                for k, v in info.class_attrs.items():
                    fn_env.self_attrs[k] = (
                        Val.replaceable(v.values, source="dataclass_field") if info.is_dataclass else v
                    )
                if stmt.name != "__init__":
                    for k, v in info.init_attrs.items():
                        fn_env.self_attrs[k] = v
            self._exec_block(stmt.body, fn_env, module_env, in_func=True)
            self._current_func = prev_func
            self._current_func_params = prev_params
            return

        if isinstance(stmt, ast.ClassDef):
            prev_cls = self._current_class
            self._current_class = stmt.name
            cls_env = module_env.copy()
            self._exec_block(stmt.body, cls_env, module_env, in_func=False)
            self._current_class = prev_cls
            return

        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            self._handle_assign(stmt, env, record_calls=True)
            return

        if isinstance(stmt, ast.AugAssign):
            self._visit_expr_calls(stmt.value, env)
            if isinstance(stmt.target, ast.Name) and isinstance(stmt.op, ast.Add):
                lhs = env.vals.get(stmt.target.id, UNKNOWN)
                rhs = self._eval_expr(stmt.value, env)
                env.vals[stmt.target.id] = self._concat_vals(lhs, rhs)
            return

        if isinstance(stmt, ast.Expr):
            if isinstance(stmt.value, ast.Call):
                self._maybe_record_cli_arg(stmt.value, env)
                self._maybe_handle_dict_update(stmt.value, env)
            self._visit_expr_calls(stmt.value, env)
            return

        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                self._visit_expr_calls(stmt.value, env)
            return

        if isinstance(stmt, ast.If):
            self._visit_expr_calls(stmt.test, env)
            env_t = env.copy()
            env_f = env.copy()
            self._exec_block(stmt.body, env_t, module_env, in_func=in_func)
            if stmt.orelse:
                self._exec_block(stmt.orelse, env_f, module_env, in_func=in_func)
            merged = merge_envs(env_t, env_f)
            env.vals = merged.vals
            env.dicts = merged.dicts
            env.seqs = merged.seqs
            env.objs = merged.objs
            env.self_attrs = merged.self_attrs
            env.cli_args = merged.cli_args
            return

        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._visit_expr_calls(stmt.iter, env)
            loop_env = env.copy()
            self._bind_loop_target(stmt.target, stmt.iter, loop_env)
            self._exec_block(stmt.body, loop_env, module_env, in_func=in_func)
            if stmt.orelse:
                self._exec_block(stmt.orelse, env.copy(), module_env, in_func=in_func)
            return

        if isinstance(stmt, ast.While):
            self._visit_expr_calls(stmt.test, env)
            self._exec_block(stmt.body, env.copy(), module_env, in_func=in_func)
            if stmt.orelse:
                self._exec_block(stmt.orelse, env.copy(), module_env, in_func=in_func)
            return

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self._visit_expr_calls(item.context_expr, env)
                if item.optional_vars is not None and isinstance(item.optional_vars, ast.Name):
                    env.vals[item.optional_vars.id] = self._eval_expr(item.context_expr, env)
            self._exec_block(stmt.body, env, module_env, in_func=in_func)
            return

        if isinstance(stmt, ast.Try):
            env_try = env.copy()
            self._exec_block(stmt.body, env_try, module_env, in_func=in_func)
            if stmt.orelse:
                self._exec_block(stmt.orelse, env_try, module_env, in_func=in_func)
            merged = env_try
            for handler in stmt.handlers:
                env_h = env.copy()
                self._exec_block(handler.body, env_h, module_env, in_func=in_func)
                merged = merge_envs(merged, env_h)
            if stmt.finalbody:
                self._exec_block(stmt.finalbody, merged, module_env, in_func=in_func)
            env.vals = merged.vals
            env.dicts = merged.dicts
            env.seqs = merged.seqs
            env.objs = merged.objs
            env.self_attrs = merged.self_attrs
            env.cli_args = merged.cli_args
            return

        if isinstance(stmt, ast.Assert):
            self._visit_expr_calls(stmt.test, env)
            if stmt.msg:
                self._visit_expr_calls(stmt.msg, env)
            return

        if isinstance(stmt, ast.Raise):
            if stmt.exc:
                self._visit_expr_calls(stmt.exc, env)
            return

        # Python 3.10+ match statements
        if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            self._visit_expr_calls(stmt.subject, env)
            for case in stmt.cases:
                self._exec_block(case.body, env.copy(), module_env, in_func=in_func)
            return

    def _maybe_record_cli_arg(self, call: ast.Call, env: Env) -> None:
        dn = dotted_name(call.func)
        if dn.endswith(".add_argument") or dn == "add_argument":
            arg_names = []
            for a in call.args:
                if isinstance(a, ast.Constant) and isinstance(a.value, str):
                    arg_names.append(a.value)
            dest = None
            default_val = UNKNOWN
            for kw in call.keywords:
                if kw.arg == "dest" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    dest = kw.value.value
                elif kw.arg == "default":
                    default_val = self._eval_expr(kw.value, env)
            if not dest:
                for an in arg_names:
                    if an.startswith("--"):
                        dest = an.lstrip("-").replace("-", "_")
                        break
                if not dest and arg_names:
                    dest = arg_names[0].lstrip("-").replace("-", "_")
            if dest:
                defs = default_val.values if default_val.kind in {"fixed", "replaceable"} else frozenset()
                env.cli_args[dest] = Val.replaceable(defs, source="cli")

    def _maybe_handle_dict_update(self, call: ast.Call, env: Env) -> None:
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "update"
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in env.dicts
        ):
            td = env.dicts[call.func.value.id]
            for a in call.args:
                sub = self._eval_dict_expr(a, env)
                if sub is not None:
                    td.entries.update(sub.entries)
                    td.complete = td.complete and sub.complete
                else:
                    td.complete = False
            for kw in call.keywords:
                if kw.arg:
                    td.entries[kw.arg] = self._eval_expr(kw.value, env)

    def _handle_assign(self, stmt: ast.Assign | ast.AnnAssign, env: Env, *, record_calls: bool) -> None:
        value = stmt.value
        if value is None:
            return
        if record_calls:
            self._visit_expr_calls(value, env)

        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        val = self._eval_expr(value, env)
        td = self._eval_dict_expr(value, env)
        ts = self._eval_seq_expr(value, env)
        to = self._eval_obj_expr(value, env)

        for tgt in targets:
            if isinstance(tgt, ast.Name):
                env.vals[tgt.id] = val
                if td is not None:
                    env.dicts[tgt.id] = td
                else:
                    env.dicts.pop(tgt.id, None)
                if ts is not None:
                    env.seqs[tgt.id] = ts
                else:
                    env.seqs.pop(tgt.id, None)
                if to is not None:
                    env.objs[tgt.id] = to
                else:
                    env.objs.pop(tgt.id, None)
            elif (
                isinstance(tgt, ast.Attribute)
                and isinstance(tgt.value, ast.Name)
                and tgt.value.id == "self"
            ):
                env.self_attrs[tgt.attr] = val
            elif (
                isinstance(tgt, ast.Subscript)
                and isinstance(tgt.value, ast.Name)
                and tgt.value.id in env.dicts
            ):
                kval = self._eval_expr(tgt.slice, env)
                if kval.kind == "fixed" and len(kval.values) == 1:
                    env.dicts[tgt.value.id].entries[next(iter(kval.values))] = val
                else:
                    env.dicts[tgt.value.id].complete = False
            elif isinstance(tgt, (ast.Tuple, ast.List)):
                # Tuple unpacking from fixed tuple/list literal.
                if isinstance(value, (ast.Tuple, ast.List)) and len(tgt.elts) == len(value.elts):
                    for te, ve in zip(tgt.elts, value.elts):
                        if isinstance(te, ast.Name):
                            env.vals[te.id] = self._eval_expr(ve, env)
                elif isinstance(value, ast.Call):
                    # e.g., args, _ = parser.parse_known_args() or HfArgumentParser.parse_args_into_dataclasses()
                    dn = dotted_name(value.func)
                    if any(dn.endswith(s) for s in ("parse_known_args", "parse_args_into_dataclasses")):
                        for idx, te in enumerate(tgt.elts):
                            if isinstance(te, ast.Name):
                                env.objs[te.id] = TrackedObj(attrs=dict(env.cli_args), replaceable=True)

    def _bind_loop_target(self, target: ast.AST, iter_node: ast.AST, env: Env) -> None:
        # Handle dict.items(), dict.values(), dict.keys()
        if isinstance(iter_node, ast.Call) and isinstance(iter_node.func, ast.Attribute):
            meth = iter_node.func.attr
            td = self._eval_dict_expr(iter_node.func.value, env)
            if td is not None and td.entries:
                if meth == "values" and isinstance(target, ast.Name):
                    env.vals[target.id] = self._merge_many(list(td.entries.values()))
                    return
                if meth == "keys" and isinstance(target, ast.Name):
                    env.vals[target.id] = Val.fixed(set(td.entries.keys()), source="loop")
                    return
                if meth == "items" and isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) == 2:
                    k_tgt, v_tgt = target.elts
                    if isinstance(k_tgt, ast.Name):
                        env.vals[k_tgt.id] = Val.fixed(set(td.entries.keys()), source="loop")
                    if isinstance(v_tgt, ast.Name):
                        env.vals[v_tgt.id] = self._merge_many(list(td.entries.values()))
                    return

        # Handle iterating over a tracked dict directly (yields keys)
        td = self._eval_dict_expr(iter_node, env)
        if td is not None and td.entries and isinstance(target, ast.Name):
            env.vals[target.id] = Val.fixed(set(td.entries.keys()), source="loop")
            return

        # Handle iterating over enumerate(...) or tqdm(...)
        if isinstance(iter_node, ast.Call):
            dn = dotted_name(iter_node.func).split(".")[-1]
            if dn in {"tqdm", "trange", "sorted", "reversed", "list", "tuple", "set"} and iter_node.args:
                self._bind_loop_target(target, iter_node.args[0], env)
                return
            if dn == "enumerate" and iter_node.args and isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) == 2:
                self._bind_loop_target(target.elts[1], iter_node.args[0], env)
                return

        # Handle sequence of literals or sequence of tuples
        if isinstance(iter_node, (ast.List, ast.Tuple, ast.Set)):
            if isinstance(target, ast.Name):
                vals = [self._eval_expr(e, env) for e in iter_node.elts]
                if vals:
                    env.vals[target.id] = self._merge_many(vals)
                return
            if isinstance(target, (ast.Tuple, ast.List)):
                if all(isinstance(e, (ast.Tuple, ast.List)) and len(e.elts) == len(target.elts) for e in iter_node.elts) and iter_node.elts:
                    for pos, te in enumerate(target.elts):
                        if isinstance(te, ast.Name):
                            env.vals[te.id] = self._merge_many([self._eval_expr(e.elts[pos], env) for e in iter_node.elts])
                    return

        ts = self._eval_seq_expr(iter_node, env)
        if ts is not None and ts.items and isinstance(target, ast.Name):
            env.vals[target.id] = self._merge_many(ts.items)

    @staticmethod
    def _merge_many(vals: list[Val]) -> Val:
        if not vals:
            return UNKNOWN
        acc = vals[0]
        for v in vals[1:]:
            acc = merge_vals(acc, v)
        return acc

    # ---- Expression evaluators ----

    def _eval_dict_expr(self, node: ast.AST, env: Env) -> TrackedDict | None:
        if isinstance(node, ast.Name):
            return env.dicts.get(node.id)
        if isinstance(node, ast.Dict):
            entries: dict[str, Val] = {}
            complete = True
            for k, v in zip(node.keys, node.values):
                if k is None:
                    sub = self._eval_dict_expr(v, env)
                    if sub is not None:
                        entries.update(sub.entries)
                        complete = complete and sub.complete
                    else:
                        complete = False
                    continue
                kval = self._eval_expr(k, env)
                if kval.kind == "fixed" and len(kval.values) == 1:
                    entries[next(iter(kval.values))] = self._eval_expr(v, env)
                else:
                    complete = False
            return TrackedDict(entries, complete)
        if isinstance(node, ast.Call) and dotted_name(node.func) == "dict":
            entries = {}
            complete = not node.args
            for kw in node.keywords:
                if kw.arg:
                    entries[kw.arg] = self._eval_expr(kw.value, env)
                else:
                    complete = False
            return TrackedDict(entries, complete)
        return None

    def _eval_seq_expr(self, node: ast.AST, env: Env) -> TrackedSeq | None:
        if isinstance(node, ast.Name):
            return env.seqs.get(node.id)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return TrackedSeq([self._eval_expr(e, env) for e in node.elts], True)
        return None

    def _eval_obj_expr(self, node: ast.AST, env: Env) -> TrackedObj | None:
        if isinstance(node, ast.Name):
            return env.objs.get(node.id)
        if isinstance(node, ast.Call):
            dn = dotted_name(node.func)
            short = dn.split(".")[-1]
            # argparse parser.parse_args() / parse_known_args()
            if short in {"parse_args", "parse_known_args"}:
                return TrackedObj(attrs=dict(env.cli_args), replaceable=True)
            # SimpleNamespace / Namespace
            if short in {"SimpleNamespace", "Namespace"}:
                attrs = {kw.arg: self._eval_expr(kw.value, env) for kw in node.keywords if kw.arg}
                return TrackedObj(cls_name=short, attrs=attrs, replaceable=False)
            # Instantiation of a class defined in the same file
            if short in self.classes:
                info = self.classes[short]
                attrs = dict(info.class_attrs)
                attrs.update(info.init_attrs)
                # Bind explicit constructor arguments.
                param_names = list(info.class_attrs.keys()) if info.is_dataclass else [p for p, _ in info.init_params]
                for idx, a in enumerate(node.args):
                    if idx < len(param_names):
                        attrs[param_names[idx]] = self._eval_expr(a, env)
                for kw in node.keywords:
                    if kw.arg:
                        attrs[kw.arg] = self._eval_expr(kw.value, env)
                return TrackedObj(cls_name=short, attrs=attrs, replaceable=False)
        return None

    def _eval_expr(self, node: ast.AST | None, env: Env) -> Val:
        if node is None:
            return UNKNOWN
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return Val.fixed({node.value}, source="literal")
            return UNKNOWN
        if isinstance(node, ast.Name):
            return env.vals.get(node.id, UNKNOWN)
        if isinstance(node, ast.Attribute):
            # self.attr
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                return env.self_attrs.get(node.attr, UNKNOWN)
            # cls.attr inside a classmethod
            if isinstance(node.value, ast.Name) and node.value.id == "cls" and self._current_class in self.classes:
                return self.classes[self._current_class].class_attrs.get(node.attr, UNKNOWN)
            # ClassName.attr
            if isinstance(node.value, ast.Name) and node.value.id in self.classes:
                return self.classes[node.value.id].class_attrs.get(node.attr, UNKNOWN)
            # Tracked object instance (including argparse `args.model`)
            if isinstance(node.value, ast.Name) and node.value.id in env.objs:
                obj = env.objs[node.value.id]
                if node.attr in obj.attrs:
                    return obj.attrs[node.attr]
                if obj.replaceable:
                    return Val.replaceable(source="cli")
            # Common config/args object names when not statically resolved
            if isinstance(node.value, ast.Name) and node.value.id in {"args", "cfg", "config", "opt", "opts", "flags", "FLAGS"}:
                if node.value.id in env.objs and node.attr in env.objs[node.value.id].attrs:
                    return env.objs[node.value.id].attrs[node.attr]
                return Val.replaceable(source="external_attr")
            return UNKNOWN

        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add):
                return self._concat_vals(self._eval_expr(node.left, env), self._eval_expr(node.right, env))
            if isinstance(node.op, ast.Mod):
                lhs = self._eval_expr(node.left, env)
                if lhs.kind == "fixed" and len(lhs.values) == 1:
                    tpl = next(iter(lhs.values))
                    if isinstance(node.right, ast.Tuple):
                        rvals = [self._eval_expr(e, env) for e in node.right.elts]
                        if all(v.kind == "fixed" for v in rvals):
                            return self._format_percent(tpl, rvals)
                    else:
                        rv = self._eval_expr(node.right, env)
                        if rv.kind == "fixed":
                            return self._format_percent(tpl, [rv])
                return UNKNOWN
            if isinstance(node.op, ast.Div):
                # Path("a") / "b" -> local path, do not treat as Hub ID
                return UNKNOWN

        if isinstance(node, ast.JoinedStr):
            acc = Val.fixed({""}, source="fstring")
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    acc = self._concat_vals(acc, Val.fixed({part.value}, source="fstring"))
                elif isinstance(part, ast.FormattedValue):
                    pv = self._eval_expr(part.value, env)
                    if pv.kind != "fixed":
                        return Val.replaceable(source="fstring_dynamic") if pv.kind == "replaceable" else UNKNOWN
                    acc = self._concat_vals(acc, pv)
                else:
                    return UNKNOWN
            return acc

        if isinstance(node, ast.IfExp):
            return merge_vals(self._eval_expr(node.body, env), self._eval_expr(node.orelse, env))

        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            # Pattern: `os.getenv("MODEL") or "org/model"` or `arg or "org/model"`
            vals = [self._eval_expr(v, env) for v in node.values]
            if vals[0].kind == "fixed":
                non_empty = {s for s in vals[0].values if s}
                if "" not in vals[0].values:
                    return vals[0]
                rest = self._merge_many(vals[1:])
                return merge_vals(Val.fixed(non_empty) if non_empty else rest, rest)
            defs: set[str] = set()
            for v in vals:
                if v.kind in {"fixed", "replaceable"}:
                    defs.update(v.values)
            if any(v.kind == "replaceable" for v in vals) or defs:
                return Val.replaceable(defs, source="or_default")
            return UNKNOWN

        if isinstance(node, ast.Subscript):
            # os.environ["KEY"]
            dn = resolve_dotted(dotted_name(node.value), self.aliases)
            if dn == "os.environ" or dn.endswith(".environ") or dn == "sys.argv":
                return Val.replaceable(source="env" if "environ" in dn else "cli")
            # Dict subscript
            td = self._eval_dict_expr(node.value, env)
            if td is not None and td.entries:
                kval = self._eval_expr(node.slice, env)
                if kval.kind == "fixed":
                    matched = [td.entries[k] for k in kval.values if k in td.entries]
                    if matched and len(matched) == len(kval.values):
                        return self._merge_many(matched)
                    return UNKNOWN
                # Finite-domain projection: if the dict is complete and all entries are Fixed,
                # subscripting it with any key can only return one of its fixed values.
                if td.complete and all(v.kind == "fixed" for v in td.entries.values()):
                    return self._merge_many(list(td.entries.values()))
                return UNKNOWN
            # Sequence subscript with integer literal
            ts = self._eval_seq_expr(node.value, env)
            if ts is not None and ts.items:
                if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int):
                    idx = node.slice.value
                    if -len(ts.items) <= idx < len(ts.items):
                        return ts.items[idx]
                if ts.complete and all(v.kind == "fixed" for v in ts.items):
                    return self._merge_many(ts.items)
            return UNKNOWN

        if isinstance(node, ast.Call):
            return self._eval_call_expr(node, env)

        return UNKNOWN

    def _eval_call_expr(self, node: ast.Call, env: Env) -> Val:
        raw_dn = dotted_name(node.func)
        dn = resolve_dotted(raw_dn, self.aliases)

        # Environment variables: os.getenv("K", default) / os.environ.get("K", default)
        if dn in {"os.getenv", "os.environ.get"} or raw_dn.endswith((".getenv", "environ.get")):
            default_node = node.args[1] if len(node.args) >= 2 else None
            for kw in node.keywords:
                if kw.arg == "default":
                    default_node = kw.value
            dval = self._eval_expr(default_node, env)
            return Val.replaceable(dval.values if dval.kind in {"fixed", "replaceable"} else frozenset(), source="env")

        # External user inputs / UI widgets / file readers
        if dn in {"input", "builtins.input"} or raw_dn.endswith((".text_input", ".Textbox", ".selectbox")):
            return Val.replaceable(source="external")

        # os.path.join / posixpath.join
        if dn in {"os.path.join", "posixpath.join"}:
            parts = [self._eval_expr(a, env) for a in node.args]
            if parts and all(p.kind == "fixed" for p in parts):
                acc = parts[0]
                for p in parts[1:]:
                    acc = self._concat_vals(self._concat_vals(acc, Val.fixed({"/"})), p)
                return acc
            return UNKNOWN

        # String methods: "/".join([...]), "...".format(...), s.strip()
        if isinstance(node.func, ast.Attribute):
            meth = node.func.attr
            if meth == "join" and len(node.args) == 1:
                sep = self._eval_expr(node.func.value, env)
                ts = self._eval_seq_expr(node.args[0], env)
                if sep.kind == "fixed" and len(sep.values) == 1 and ts is not None and ts.items and all(i.kind == "fixed" for i in ts.items):
                    sep_s = next(iter(sep.values))
                    acc = ts.items[0]
                    for item in ts.items[1:]:
                        acc = self._concat_vals(self._concat_vals(acc, Val.fixed({sep_s})), item)
                    return acc
            elif meth == "format":
                tpl_v = self._eval_expr(node.func.value, env)
                if tpl_v.kind == "fixed" and len(tpl_v.values) == 1:
                    tpl = next(iter(tpl_v.values))
                    pos = [self._eval_expr(a, env) for a in node.args]
                    kws = {kw.arg: self._eval_expr(kw.value, env) for kw in node.keywords if kw.arg}
                    if all(v.kind == "fixed" for v in pos) and all(v.kind == "fixed" for v in kws.values()):
                        return self._format_str(tpl, pos, kws)
            elif meth in {"strip", "lstrip", "rstrip"} and not node.args:
                base = self._eval_expr(node.func.value, env)
                if base.kind == "fixed":
                    return Val.fixed({getattr(s, meth)() for s in base.values}, source=base.source)
            elif meth == "get":
                # dict.get(key, default)
                td = self._eval_dict_expr(node.func.value, env)
                if td is not None and td.entries and node.args:
                    kval = self._eval_expr(node.args[0], env)
                    default_node = node.args[1] if len(node.args) >= 2 else None
                    for kw in node.keywords:
                        if kw.arg == "default":
                            default_node = kw.value
                    dval = self._eval_expr(default_node, env) if default_node is not None else None
                    if kval.kind == "fixed":
                        hits = [td.entries[k] for k in kval.values if k in td.entries]
                        if len(hits) == len(kval.values):
                            return self._merge_many(hits)
                        if not hits and dval is not None:
                            return dval
                        return UNKNOWN
                    # Dynamic key into complete fixed dict:
                    if td.complete and all(v.kind == "fixed" for v in td.entries.values()):
                        if dval is None:
                            return self._merge_many(list(td.entries.values()))
                        if dval.kind == "fixed":
                            return merge_vals(self._merge_many(list(td.entries.values())), dval)
                        # Fallback is replaceable (e.g. `MODEL_MAP.get(args.m, args.m)`)
                        return Val.replaceable(
                            self._merge_many(list(td.entries.values())).values | dval.values,
                            source="dict_fallback",
                        )
                # Unknown dict `.get(key, "org/default")` -> replaceable with default
                if len(node.args) >= 2:
                    dval = self._eval_expr(node.args[1], env)
                    if dval.kind == "fixed":
                        return Val.replaceable(dval.values, source="config_get_default")
                return UNKNOWN

        # getattr(obj, "attr", default)
        if dn in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
            attr_v = self._eval_expr(node.args[1], env)
            dval = self._eval_expr(node.args[2], env) if len(node.args) >= 3 else UNKNOWN
            if attr_v.kind == "fixed" and len(attr_v.values) == 1:
                attr_name = next(iter(attr_v.values))
                obj = self._eval_obj_expr(node.args[0], env)
                if obj is not None and attr_name in obj.attrs:
                    return obj.attrs[attr_name]
            if dval.kind in {"fixed", "replaceable"}:
                return Val.replaceable(dval.values, source="getattr_default")
            return UNKNOWN

        return UNKNOWN

    @staticmethod
    def _concat_vals(a: Val, b: Val) -> Val:
        if a.kind == "fixed" and b.kind == "fixed":
            if len(a.values) * len(b.values) > MAX_SET_SIZE:
                return UNKNOWN
            return Val.fixed({x + y for x in a.values for y in b.values}, source="concat")
        if a.kind == "replaceable" or b.kind == "replaceable":
            return Val.replaceable(source="concat_dynamic")
        return UNKNOWN

    @staticmethod
    def _format_str(tpl: str, pos: list[Val], kws: dict[str, Val]) -> Val:
        combos: list[tuple[list[str], dict[str, str]]] = [([], {})]
        for v in pos:
            combos = [(p + [s], kw) for p, kw in combos for s in v.values]
            if len(combos) > MAX_SET_SIZE:
                return UNKNOWN
        for k, v in kws.items():
            combos = [(p, {**kw, k: s}) for p, kw in combos for s in v.values]
            if len(combos) > MAX_SET_SIZE:
                return UNKNOWN
        out = set()
        for p, kw in combos:
            try:
                out.add(tpl.format(*p, **kw))
            except Exception:
                return UNKNOWN
        return Val.fixed(out, source="format")

    @staticmethod
    def _format_percent(tpl: str, vals: list[Val]) -> Val:
        combos: list[list[str]] = [[]]
        for v in vals:
            combos = [c + [s] for c in combos for s in v.values]
            if len(combos) > MAX_SET_SIZE:
                return UNKNOWN
        out = set()
        for c in combos:
            try:
                out.add(tpl % (tuple(c) if len(c) > 1 else c[0]))
            except Exception:
                return UNKNOWN
        return Val.fixed(out, source="percent_format")

    # ---- Loading call matching & inspection ----

    def _visit_expr_calls(self, node: ast.AST, env: Env) -> None:
        """Walk an expression tree, handling comprehension scopes and checking all ast.Call nodes."""
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            comp_env = env.copy()
            for gen in node.generators:
                self._visit_expr_calls(gen.iter, comp_env)
                self._bind_loop_target(gen.target, gen.iter, comp_env)
                for if_clause in gen.ifs:
                    self._visit_expr_calls(if_clause, comp_env)
            if isinstance(node, ast.DictComp):
                self._visit_expr_calls(node.key, comp_env)
                self._visit_expr_calls(node.value, comp_env)
            else:
                self._visit_expr_calls(node.elt, comp_env)
            return

        if isinstance(node, ast.Lambda):
            lam_env = env.copy()
            self._bind_params(node.args, lam_env)
            self._visit_expr_calls(node.body, lam_env)
            return

        if isinstance(node, ast.Call):
            # Visit child expressions first (nested calls).
            self._visit_expr_calls(node.func, env)
            for a in node.args:
                self._visit_expr_calls(a, env)
            for kw in node.keywords:
                self._visit_expr_calls(kw.value, env)
            self._inspect_call(node, env)
            return

        for child in ast.iter_child_nodes(node):
            self._visit_expr_calls(child, env)

    def _match_loading_call(self, call: ast.Call) -> tuple[str, str, int, tuple[str, ...], bool] | None:
        """Return (callee_label, kind_mode, pos_index, kw_names, require_hf_prefix) or None."""
        raw = dotted_name(call.func)
        if not raw:
            return None
        resolved = resolve_dotted(raw, self.aliases)
        last = resolved.split(".")[-1]

        # 1. Core 4 Hugging Face entry points
        if last in CORE_SINKS:
            # Avoid false triggers on locally defined `def load_dataset(...)` when HF datasets isn't imported.
            if last == "load_dataset" and raw == "load_dataset" and "load_dataset" in self.local_defs and "datasets" not in self.libraries:
                return None
            kind_mode, pos_idx, kw_names = CORE_ARG_SPEC[last]
            return last, kind_mode, pos_idx, kw_names, False

        # 2. Library-qualified signatures from the study screening catalogue
        for lib, sig_call, kind_mode, pos_idx, kw_names, req_hf, strict_recv in LIBRARY_SIGNATURES:
            if not (resolved == sig_call or resolved.endswith("." + sig_call)):
                continue
            if strict_recv:
                # Generic names like `.load` must resolve directly to the target library.
                if not (resolved.startswith(lib + ".") or resolved == f"{lib}.{sig_call}"):
                    continue
            else:
                if lib not in self.libraries and not resolved.startswith(lib + "."):
                    continue
            return sig_call, kind_mode, pos_idx, kw_names, req_hf

        return None

    def _extract_arg_node(
        self,
        call: ast.Call,
        pos_idx: int,
        kw_names: tuple[str, ...],
        env: Env,
    ) -> tuple[ast.AST | None, Val | None]:
        """Extract the target argument AST node (or direct Val from **kwargs dict)."""
        for kw in call.keywords:
            if kw.arg in kw_names:
                return kw.value, None
        if len(call.args) > pos_idx and not isinstance(call.args[pos_idx], ast.Starred):
            return call.args[pos_idx], None
        # Check **kwargs unpacking from a tracked dict in the same file
        for kw in call.keywords:
            if kw.arg is None:
                td = self._eval_dict_expr(kw.value, env)
                if td is not None:
                    for name in kw_names:
                        if name in td.entries:
                            return None, td.entries[name]
        return None, None

    def _determine_rel_type(self, call: ast.Call, kind_mode: str, env: Env) -> str | None:
        """Return 'model', 'dataset', 'unknown', or None (skip, e.g. repo_type='space')."""
        if kind_mode in {"model", "dataset"}:
            return kind_mode
        # kind_mode == "repo_type": check `repo_type` keyword argument
        rt_node = None
        for kw in call.keywords:
            if kw.arg == "repo_type":
                rt_node = kw.value
                break
        if rt_node is None:
            # Check **kwargs dict
            for kw in call.keywords:
                if kw.arg is None:
                    td = self._eval_dict_expr(kw.value, env)
                    if td is not None and "repo_type" in td.entries:
                        rv = td.entries["repo_type"]
                        return self._interpret_repo_type(rv)
            return "model"
        if isinstance(rt_node, ast.Constant) and rt_node.value is None:
            return "model"
        rv = self._eval_expr(rt_node, env)
        return self._interpret_repo_type(rv)

    @staticmethod
    def _interpret_repo_type(rv: Val) -> str | None:
        if rv.kind != "fixed" or len(rv.values) != 1:
            return "unknown"
        rt = next(iter(rv.values)).strip().lower()
        if rt in {"dataset", "datasets"}:
            return "dataset"
        if rt in {"model", "models", ""}:
            return "model"
        if rt in {"space", "spaces"}:
            return None  # Hub Space, neither model nor dataset
        return "unknown"

    def _inspect_call(self, call: ast.Call, env: Env) -> None:
        # Record calls to local functions for optional 1-hop intrafile wrapper sensitivity.
        raw_dn = dotted_name(call.func)
        if raw_dn in self.local_defs:
            arg_vals = [self._eval_expr(a, env) for a in call.args]
            kw_vals = {kw.arg: self._eval_expr(kw.value, env) for kw in call.keywords if kw.arg}
            self.wrapper_calls[raw_dn].append((self._current_addr, call.lineno, arg_vals, kw_vals))

        matched = self._match_loading_call(call)
        if matched is None:
            return
        callee, kind_mode, pos_idx, kw_names, req_hf = matched

        rel_type = self._determine_rel_type(call, kind_mode, env)
        if rel_type is None:
            return

        arg_node, unpacked_val = self._extract_arg_node(call, pos_idx, kw_names, env)
        call_text = (ast.get_source_segment(self._current_src, call) or "").strip()
        if len(call_text) > 200:
            call_text = call_text[:197] + "..."

        # Record 1-hop intrafile wrapper if arg is directly a parameter of the enclosing top-level function.
        if (
            self._current_func
            and "." not in self._current_func
            and isinstance(arg_node, ast.Name)
            and arg_node.id in self._current_func_params
        ):
            pidx = self._current_func_params.index(arg_node.id)
            self.wrapper_defs[self._current_func].append({
                "param_idx": pidx,
                "param_name": arg_node.id,
                "rel_type": rel_type,
                "callee": callee,
                "file": self._current_addr,
                "line": call.lineno,
                "end_line": call.end_lineno or call.lineno,
                "call_text": call_text,
                "req_hf": req_hf,
            })

        val = unpacked_val if unpacked_val is not None else self._eval_expr(arg_node, env)

        if rel_type == "unknown":
            self.findings.append(SiteFinding(
                file=self._current_addr,
                line=call.lineno,
                end_line=call.end_lineno or call.lineno,
                callee=callee,
                call_text=call_text,
                rel_type="unknown",
                status="undetermined",
                source_kind="dynamic_repo_type",
            ))
            return

        if val.kind == "fixed":
            canon_ids: list[str] = []
            bare_ids: list[str] = []
            out_type = rel_type
            for s in sorted(val.values):
                st, rtype, cid, _ = canonicalize_candidate(
                    s, rel_type, repo_root=self.repo_root, file_rel=self._current_addr, require_hf_prefix=req_hf
                )
                if st == "canonical" and cid:
                    canon_ids.append(cid)
                    out_type = rtype or out_type
                elif st == "bare" and cid:
                    bare_ids.append(cid)
            if canon_ids:
                self.findings.append(SiteFinding(
                    file=self._current_addr,
                    line=call.lineno,
                    end_line=call.end_lineno or call.lineno,
                    callee=callee,
                    call_text=call_text,
                    rel_type=out_type,
                    status="determined",
                    identities=canon_ids,
                    bare_names=bare_ids,
                    source_kind=val.source or "fixed",
                ))
            elif bare_ids:
                self.findings.append(SiteFinding(
                    file=self._current_addr,
                    line=call.lineno,
                    end_line=call.end_lineno or call.lineno,
                    callee=callee,
                    call_text=call_text,
                    rel_type=rel_type,
                    status="dropped_bare",
                    bare_names=bare_ids,
                    source_kind=val.source or "fixed",
                ))
            else:
                self.findings.append(SiteFinding(
                    file=self._current_addr,
                    line=call.lineno,
                    end_line=call.end_lineno or call.lineno,
                    callee=callee,
                    call_text=call_text,
                    rel_type=rel_type,
                    status="rejected_path",
                    source_kind=val.source or "fixed",
                ))
            return

        # Replaceable or unknown -> undetermined site (optionally carrying replaceable defaults).
        rep_defs: list[str] = []
        bare_defs: list[str] = []
        out_type = rel_type
        if val.kind == "replaceable" and val.values:
            for s in sorted(val.values):
                st, rtype, cid, _ = canonicalize_candidate(
                    s, rel_type, repo_root=self.repo_root, file_rel=self._current_addr, require_hf_prefix=req_hf
                )
                if st == "canonical" and cid:
                    rep_defs.append(cid)
                    out_type = rtype or out_type
                elif st == "bare" and cid:
                    bare_defs.append(cid)
        self.findings.append(SiteFinding(
            file=self._current_addr,
            line=call.lineno,
            end_line=call.end_lineno or call.lineno,
            callee=callee,
            call_text=call_text,
            rel_type=out_type,
            status="undetermined",
            replaceable_defaults=rep_defs,
            bare_names=bare_defs,
            source_kind=val.source or "unknown",
        ))

    def _resolve_intrafile_wrappers(self) -> None:
        """Optional sensitivity: 1-hop calls within the same file to a wrapper function."""
        for fn_name, wdefs in self.wrapper_defs.items():
            calls = self.wrapper_calls.get(fn_name)
            if not calls:
                continue
            for wd in wdefs:
                if wd["rel_type"] == "unknown":
                    continue
                pidx, pname = wd["param_idx"], wd["param_name"]
                all_fixed = True
                collected: set[str] = set()
                for _addr, _line, arg_vals, kw_vals in calls:
                    v = kw_vals.get(pname) if pname in kw_vals else (arg_vals[pidx] if pidx < len(arg_vals) else UNKNOWN)
                    if v.kind != "fixed":
                        all_fixed = False
                        break
                    collected.update(v.values)
                if not all_fixed or not collected:
                    continue
                canon_ids = []
                out_type = wd["rel_type"]
                for s in sorted(collected):
                    st, rtype, cid, _ = canonicalize_candidate(
                        s, wd["rel_type"], repo_root=self.repo_root, file_rel=wd["file"], require_hf_prefix=wd["req_hf"]
                    )
                    if st == "canonical" and cid:
                        canon_ids.append(cid)
                        out_type = rtype or out_type
                if canon_ids:
                    self.wrapper_findings.append(SiteFinding(
                        file=wd["file"],
                        line=wd["line"],
                        end_line=wd["end_line"],
                        callee=wd["callee"],
                        call_text=wd["call_text"],
                        rel_type=out_type,
                        status="determined",
                        identities=canon_ids,
                        source_kind="intrafile_wrapper",
                        via_wrapper=True,
                    ))


# ---------------------------------------------------------------------------
# 5. Repository runner
# ---------------------------------------------------------------------------

def parse_repo_file(rel_path: str, raw: bytes) -> list[tuple[str, str, ast.Module]] | None:
    if rel_path.endswith(".py"):
        try:
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            text = raw.decode(encoding, errors="replace")
        except (SyntaxError, LookupError, UnicodeError):
            text = raw.decode("utf-8", errors="replace")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(text, filename=rel_path)
        except (SyntaxError, ValueError):
            return None
        return [(rel_path, text, tree)]

    if rel_path.endswith(".ipynb"):
        try:
            nb = json.loads(raw.decode("utf-8", errors="replace"))
            cells = nb.get("cells", [])
        except (json.JSONDecodeError, AttributeError):
            return None
        units = []
        for idx, cell in enumerate(cells):
            if not isinstance(cell, dict) or cell.get("cell_type") != "code":
                continue
            src = cell.get("source", "")
            text = "".join(src) if isinstance(src, list) else str(src)
            cleaned = strip_notebook_magics(text)
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = ast.parse(cleaned, filename=f"{rel_path}#cell={idx}")
            except (SyntaxError, ValueError):
                continue
            units.append((f"{rel_path}#cell={idx}", cleaned, tree))
        return units or None

    return None


def analyze_repository(source_root: Path, rel_files: list[str]) -> dict:
    """Run the deterministic AST baseline on one frozen source tree."""
    t0 = time.perf_counter()
    py_files = 0
    ipynb_files = 0
    parse_failures = 0
    strict_findings: list[SiteFinding] = []
    wrapper_findings: list[SiteFinding] = []

    for rel_path in sorted(rel_files):
        p = Path(rel_path)
        if p.parts and p.parts[0] in DENIED_ROOTS or p.name in DENIED_BASENAMES:
            continue
        if not rel_path.endswith((".py", ".ipynb")):
            continue
        full = source_root / rel_path
        try:
            raw = full.read_bytes()
        except OSError:
            continue
        if rel_path.endswith(".py"):
            py_files += 1
        else:
            ipynb_files += 1
        units = parse_repo_file(rel_path, raw)
        if not units:
            if rel_path.endswith(".py"):
                parse_failures += 1
            continue
        fa = FileAnalyzer(rel_path, units, repo_root=source_root)
        fa.analyze()
        strict_findings.extend(fa.findings)
        wrapper_findings.extend(fa.wrapper_findings)

    elapsed = time.perf_counter() - t0

    # Deduplicate emitted canonical (type, identity) pairs while keeping site evidence.
    strict_records: dict[tuple[str, str], list[dict]] = defaultdict(list)
    default_records: dict[tuple[str, str], list[dict]] = defaultdict(list)
    wrapper_records: dict[tuple[str, str], list[dict]] = defaultdict(list)
    bare_records: dict[tuple[str, str], list[dict]] = defaultdict(list)
    site_status_counts: Counter = Counter()

    for f in strict_findings:
        site_status_counts[f.status] += 1
        ev = {
            "file": f.file,
            "line": f.line,
            "callee": f.callee,
            "call": f.call_text,
            "source_kind": f.source_kind,
        }
        if f.status == "determined":
            for ident in f.identities:
                strict_records[(f.rel_type, ident)].append(ev)
        elif f.status == "undetermined":
            for ident in f.replaceable_defaults:
                default_records[(f.rel_type, ident)].append(ev)
        for bn in f.bare_names:
            bare_records[(f.rel_type, bn)].append(ev)

    for f in wrapper_findings:
        ev = {
            "file": f.file,
            "line": f.line,
            "callee": f.callee,
            "call": f.call_text,
            "source_kind": f.source_kind,
        }
        for ident in f.identities:
            wrapper_records[(f.rel_type, ident)].append(ev)

    return {
        "elapsed_seconds": elapsed,
        "py_files": py_files,
        "ipynb_files": ipynb_files,
        "py_parse_failures": parse_failures,
        "site_status_counts": dict(site_status_counts),
        "strict_emitted": {f"{ty}::{ident}": evs for (ty, ident), evs in sorted(strict_records.items())},
        "wrapper_only_emitted": {
            f"{ty}::{ident}": evs
            for (ty, ident), evs in sorted(wrapper_records.items())
            if (ty, ident) not in strict_records
        },
        "replaceable_default_emitted": {
            f"{ty}::{ident}": evs
            for (ty, ident), evs in sorted(default_records.items())
            if (ty, ident) not in strict_records
        },
        "dropped_bare_names": {f"{ty}::{ident}": evs for (ty, ident), evs in sorted(bare_records.items())},
    }


# ---------------------------------------------------------------------------
# 6. Study evaluation with exact parity to EXP-2026-005 analysis/
# ---------------------------------------------------------------------------

def f2(x: float) -> str:
    return str(Decimal(repr(x)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def quantile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    z = (len(ordered) - 1) * p
    lo, hi = math.floor(z), math.ceil(z)
    return ordered[lo] + (z - lo) * (ordered[hi] - ordered[lo])


def derived_seed(study_seed: str, suffix: str = "main") -> int:
    return int.from_bytes(hashlib.sha256(f"{study_seed}:EXP-2026-005:{suffix}".encode()).digest()[:8])


def score_macro_recall_and_ci(
    repos: list[str],
    ref_inv: dict[tuple[str, str], set[str]],
    emitted_by_repo_type: dict[tuple[str, str], set[str]],
    typ: str,
    *,
    study_seed: str,
    replicates: int = 2000,
) -> dict:
    """Exact parity with score_inventory.py:_c2 and survey_intervals.py:_intervals."""
    n = len(repos)
    pairs = []
    for repo in repos:
        inv = ref_inv.get((repo, typ), set())
        if not inv:
            pairs.append((0.0, 0.0))
        else:
            em = emitted_by_repo_type.get((repo, typ), set())
            hits = sum(1 for ident in inv if ident in em)
            pairs.append((hits / len(inv), 1.0))

    num = sum(x for x, _ in pairs)
    den = sum(y for _, y in pairs)
    est = num / den if den else None

    rng = random.Random(derived_seed(study_seed, "main"))
    draws = []
    for _ in range(replicates):
        indices = [rng.randrange(n) for _ in range(n)]
        _ = rng.getrandbits(64)  # match survey_intervals.py RNG stream exactly
        counts = Counter(indices)
        a = sum(counts[i] * pairs[i][0] for i in range(n))
        b = sum(counts[i] * pairs[i][1] for i in range(n))
        draws.append(a / b if b else None)

    valid_draws = [v for v in draws if v is not None]
    ci = [quantile(valid_draws, 0.025), quantile(valid_draws, 0.975)] if len(valid_draws) == replicates else None
    # Non-response sensitivity bounds (M_RETRIEVAL=25 + M_ANNOTATION=8 = 33, 0 run failures)
    m_missing = 33
    bounds = [est * den / (den + m_missing), (est * den + m_missing) / (den + m_missing)] if est is not None else None
    return {
        "estimate": est,
        "numerator": num,
        "denominator": int(den),
        "ci_95": ci,
        "bounds": bounds,
        "replicates": replicates,
    }


def evaluate_study(analysis_dir: Path, out_json: Path | None = None) -> dict:
    root = Path(__file__).resolve().parents[3]
    runs_root = root / "experiments/EXP-2026-005/annotation/.deployment/study-e5b58dbfb3ba43fd9b36c257bd52f33c/runs"

    manifest = json.loads((analysis_dir / "bundle/manifest.json").read_text())
    study_seed = manifest["analysis"]["study_seed"]
    replicates = manifest["analysis"]["bootstrap_replicates"]

    repositories = json.loads((analysis_dir / "bundle/repositories.json").read_text())
    repos = [r["repo"] for r in repositories]
    assert len(repos) == 89, len(repos)

    sites = json.loads((analysis_dir / "bundle/sites.json").read_text())
    outputs = json.loads((analysis_dir / "bundle/outputs.json").read_text())
    runs = json.loads((analysis_dir / "bundle/runs.json").read_text())
    presplit = json.loads((analysis_dir / "audit_presplit.json").read_text())
    scope = presplit["scope"]
    intervals = json.loads((analysis_dir / "analysis/intervals.json").read_text())["result"]["domains"]
    failure_analysis = json.loads((root / "architecture-review/failure-analysis.json").read_text())
    decisions = [
        json.loads(line)
        for line in (analysis_dir / "audit_decisions.jsonl").read_text().splitlines()
        if line.strip()
    ]
    dmap = {(d["repo"], d["type"], d["identity"]): d for d in decisions}
    author_audit = {
        (d["repo"], d["type"], d["identity"]): d
        for d in (
            json.loads(line)
            for line in (Path(__file__).with_name("ast_baseline_author_audit.jsonl")).read_text().splitlines()
            if line.strip()
        )
    }

    # Build locked reference inventory I_{ir}
    ref_inv: dict[tuple[str, str], set[str]] = defaultdict(set)
    for s in sites:
        if s["eligible"] and s["determined"]:
            for ident in s["identities"]:
                ref_inv[(s["repo"], s["type"])].add(ident["id"])
    ref_rels = sorted(
        (repo, typ, ident)
        for (repo, typ), idents in ref_inv.items()
        for ident in idents
    )
    assert len(ref_rels) == 95, len(ref_rels)

    # Parity self-check: reproduce T01 (aibomgen-cli) model & T05 (deltacodec) dataset recall + 95% CI
    complete_runs = {(r["repo"], r["tool"]) for r in runs if r["status"] == "complete"}
    for tool_code, typ in (("T01", "model"), ("T05", "dataset")):
        em = defaultdict(set)
        for o in outputs:
            if o["tool"] == tool_code and o["type"] == typ and o["canonical"] and (o["repo"], tool_code) in complete_runs:
                em[(o["repo"], typ)].add(o["identity"])
        chk = score_macro_recall_and_ci(repos, ref_inv, em, typ, study_seed=study_seed, replicates=replicates)
        ref_dom = intervals[f"c2/{tool_code}/{typ}"]
        assert abs(chk["estimate"] - ref_dom["estimate"]) < 1e-12, (tool_code, typ, chk, ref_dom)
        assert abs(chk["ci_95"][0] - ref_dom["interval"][0]) < 1e-12, (tool_code, typ, chk, ref_dom)
        assert abs(chk["ci_95"][1] - ref_dom["interval"][1]) < 1e-12, (tool_code, typ, chk, ref_dom)

    # Run deterministic AST baseline on all 89 frozen repositories
    wall_start = time.perf_counter()
    per_repo = {}
    for repo in repos:
        if repo in scope:
            rd = Path(scope[repo]["run"])
        else:
            base = runs_root / repo / "discovery" / "A"
            cands = sorted(p for p in base.iterdir() if (p / "source").is_dir() and (p / "checkout.json").is_file())
            assert len(cands) == 1, (repo, cands)
            rd = cands[0]
        ck = json.loads((rd / "checkout.json").read_text())
        res = analyze_repository(rd / "source", list(ck["files"]))
        per_repo[repo] = res
    wall_total = time.perf_counter() - wall_start

    # Helper to build emitted maps for each mode
    def build_emitted(include_wrapper: bool = False, include_defaults: bool = False) -> dict[tuple[str, str], set[str]]:
        em: dict[tuple[str, str], set[str]] = defaultdict(set)
        for repo, res in per_repo.items():
            for key in res["strict_emitted"]:
                ty, ident = key.split("::", 1)
                em[(repo, ty)].add(ident)
            if include_wrapper:
                for key in res["wrapper_only_emitted"]:
                    ty, ident = key.split("::", 1)
                    em[(repo, ty)].add(ident)
            if include_defaults:
                for key in res["replaceable_default_emitted"]:
                    ty, ident = key.split("::", 1)
                    em[(repo, ty)].add(ident)
        return em

    modes = {
        "strict": build_emitted(False, False),
        "strict_plus_intrafile_wrapper": build_emitted(True, False),
        "strict_plus_replaceable_defaults": build_emitted(False, True),
    }

    recall_results = {}
    for mode_name, em in modes.items():
        recall_results[mode_name] = {
            typ: score_macro_recall_and_ci(repos, ref_inv, em, typ, study_seed=study_seed, replicates=replicates)
            for typ in ("model", "dataset")
        }

    # Table 5 breakdown using exact relation attributes from architecture-review/failure-analysis.json
    rel_meta = {
        (r["repository"], r["type"], r["identity"]): r
        for r in failure_analysis["partC"]["relations"]
    }
    assert set(rel_meta) == set(ref_rels)

    lit_map = [
        ("literal written in the loading call", "At the loading site"),
        ("literal elsewhere in a .py file", "Elsewhere in a Python file"),
        ("literal only in notebooks (.ipynb)", "Only in a notebook"),
        ("string not present literally in any in-scope file", "In no file of the source tree"),
    ]
    main_callees = ["from_pretrained", "load_dataset", "snapshot_download", "hf_hub_download"]

    def table5_breakdown(em: dict[tuple[str, str], set[str]]) -> dict:
        def row_stats(xs: list[tuple[str, str, str]]) -> dict:
            found_baseline = [x for x in xs if x[2] in em.get((x[0], x[1]), set())]
            found_any9 = [x for x in xs if rel_meta[x]["found_by"]]
            found_union_with_9 = [x for x in xs if (x[2] in em.get((x[0], x[1]), set())) or rel_meta[x]["found_by"]]
            only_baseline = [x for x in xs if (x[2] in em.get((x[0], x[1]), set())) and not rel_meta[x]["found_by"]]
            return {
                "relations": len(xs),
                "found_by_baseline": len(found_baseline),
                "found_by_any_9": len(found_any9),
                "found_by_union_with_9": len(found_union_with_9),
                "newly_found_missed_by_all_9": len(only_baseline),
            }

        by_where = {
            lab: row_stats([x for x in ref_rels if rel_meta[x]["literal"] == k])
            for k, lab in lit_map
        }
        by_callee = {
            c: row_stats([x for x in ref_rels if rel_meta[x]["callee"] == c])
            for c in main_callees
        }
        by_callee["Other"] = row_stats([x for x in ref_rels if rel_meta[x]["callee"] not in main_callees])
        by_type = {
            "Model": row_stats([x for x in ref_rels if x[1] == "model"]),
            "Dataset": row_stats([x for x in ref_rels if x[1] == "dataset"]),
        }
        return {
            "where_written": by_where,
            "loading_function": by_callee,
            "relation_type": by_type,
            "all_relations": row_stats(ref_rels),
        }

    # Inventory of every emitted strict record + non-reference record details for full audit
    # Also cross-check against prior audit_decisions.jsonl and undetermined reference sites.
    undetermined_sites_by_repo: dict[str, list[dict]] = defaultdict(list)
    for s in sites:
        if s["eligible"] and not s["determined"]:
            undetermined_sites_by_repo[s["repo"]].append(s)

    strict_all_records = []
    non_ref_records = []
    for repo in repos:
        res = per_repo[repo]
        for key, evs in res["strict_emitted"].items():
            ty, ident = key.split("::", 1)
            in_ref = ident in ref_inv.get((repo, ty), set())
            other_type = "dataset" if ty == "model" else "model"
            in_ref_other_type = ident in ref_inv.get((repo, other_type), set())
            prior_audit = dmap.get((repo, ty, ident))
            rec = {
                "repo": repo,
                "type": ty,
                "identity": ident,
                "in_reference": in_ref,
                "in_reference_other_type": in_ref_other_type,
                "prior_llm_audit": (
                    {"decision": prior_audit["decision"], "reason_tag": prior_audit["reason_tag"], "note": prior_audit["note"]}
                    if prior_audit
                    else None
                ),
                "evidence": evs,
            }
            strict_all_records.append(rec)
            if not in_ref:
                non_ref_records.append(rec)

    # Missed reference relations diagnostics (strict mode)
    strict_em = modes["strict"]
    missed_relations = []
    newly_recovered_relations = []
    for x in ref_rels:
        repo, ty, ident = x
        hit = ident in strict_em.get((repo, ty), set())
        meta = rel_meta[x]
        if not hit:
            missed_relations.append({
                "repo": repo,
                "type": ty,
                "identity": ident,
                "where_written": meta["literal"],
                "callee": meta["callee"],
                "channels": meta["channels"],
                "depths": meta["depths"],
                "found_by_9": meta["found_by"],
            })
        elif not meta["found_by"]:
            newly_recovered_relations.append({
                "repo": repo,
                "type": ty,
                "identity": ident,
                "where_written": meta["literal"],
                "callee": meta["callee"],
                "evidence": per_repo[repo]["strict_emitted"].get(f"{ty}::{ident}", []),
            })

    # Aggregate site & runtime stats
    total_py = sum(r["py_files"] for r in per_repo.values())
    total_ipynb = sum(r["ipynb_files"] for r in per_repo.values())
    total_parse_fail = sum(r["py_parse_failures"] for r in per_repo.values())
    site_counts = Counter()
    for r in per_repo.values():
        site_counts.update(r["site_status_counts"])
    total_defaults = sum(len(r["replaceable_default_emitted"]) for r in per_repo.values())
    total_wrapper_only = sum(len(r["wrapper_only_emitted"]) for r in per_repo.values())
    total_dropped_bare = sum(len(r["dropped_bare_names"]) for r in per_repo.values())

    # Collect existing 9 configurations' headline numbers for direct comparison
    tool_codes = json.loads((root / "experiments/EXP-2026-005/pipeline/tool_codes.json").read_text())
    existing_configs = [
        ("aibomgen-cli_default.json", "aibomgen-cli, default"),
        ("airom_pinned-rules.json", "airom, pinned rules"),
        ("cdxgen_aibom.json", "cdxgen, AIBOM mode"),
        ("cdxgen_t-ai.json", "cdxgen, T-AI mode"),
        ("deltacodec-aibom-cli_default.json", "deltacodec-aibom-cli, default"),
        ("hts-aibom_default.json", "hts-aibom, default"),
        ("operational-aibom_default.json", "operational-aibom, default"),
        ("trusera-ai-bom_default.json", "trusera-ai-bom, default"),
        ("trusera-ai-bom_deep.json", "trusera-ai-bom, --deep"),
    ]
    comparison = []
    for recipe, lab in existing_configs:
        tc = tool_codes[recipe]
        ac = failure_analysis["tables"]["audit_causes"][lab]
        comparison.append({
            "configuration": lab,
            "tool_code": tc,
            "model_recall": intervals[f"c2/{tc}/model"]["estimate"],
            "model_ci95": intervals[f"c2/{tc}/model"]["interval"],
            "dataset_recall": intervals[f"c2/{tc}/dataset"]["estimate"],
            "dataset_ci95": intervals[f"c2/{tc}/dataset"]["interval"],
            "emitted": ac["emitted"],
            "confirmed": ac["confirmed"],
            "unsubstantiated": ac["unsub"],
            "invalid": ac["invalid"],
            "legacy_alias": ac["legacy"],
        })

    # Complete output-audit classification of all 93 strict emitted records,
    # under the study's RQ3 audit definitions: reference match, then the main
    # audit_decisions.jsonl label for shared keys, then the author labels in
    # ast_baseline_author_audit.jsonl for the remaining records.
    strict_audit_counts: Counter = Counter()
    strict_cause_counts: Counter = Counter()
    audited_non_ref = []
    for rec in strict_all_records:
        if rec["in_reference"]:
            strict_audit_counts["confirmed"] += 1
            strict_cause_counts["confirmed:matches_locked_reference"] += 1
            continue
        prior = rec["prior_llm_audit"]
        if prior is not None:
            dec = prior["decision"]
            tag = prior["reason_tag"]
            note = prior["note"]
            basis = "prior_audit_decisions_jsonl"
        elif (rec["repo"], rec["type"], rec["identity"]) in author_audit:
            # Records outside the reference inventory and the main output audit,
            # labelled by the authors under the main audit's definitions.
            own = author_audit[(rec["repo"], rec["type"], rec["identity"])]
            dec = own["decision"]
            tag = own["reason_tag"]
            note = own["note"]
            basis = own["basis"]
        else:
            dec = "unaudited"
            tag = "unaudited"
            note = "Requires manual source audit"
            basis = "unaudited"
        strict_audit_counts[dec] += 1
        strict_cause_counts[f"{dec}:{tag}"] += 1
        audited_non_ref.append({**rec, "audit_decision": dec, "audit_reason_tag": tag, "audit_basis": basis, "audit_note": note})

    result = {
        "script": "paper/tosem/scripts/ast_local_baseline.py",
        "parity_check": "PASS (reproduced T01/model and T05/dataset recall and 95% bootstrap CI to <1e-12)",
        "repositories": len(repos),
        "runtime": {
            "wall_seconds_total": round(wall_total, 4),
            "per_repo_mean_ms": round(1000 * wall_total / len(repos), 2),
            "per_repo_max_ms": round(1000 * max(r["elapsed_seconds"] for r in per_repo.values()), 2),
            "py_files_scanned": total_py,
            "ipynb_files_scanned": total_ipynb,
            "py_parse_failures": total_parse_fail,
        },
        "site_counts": dict(site_counts),
        "counts": {
            "strict_emitted_records": len(strict_all_records),
            "strict_in_reference": sum(1 for r in strict_all_records if r["in_reference"]),
            "strict_non_reference": len(non_ref_records),
            "strict_non_reference_with_prior_audit": sum(1 for r in non_ref_records if r["prior_llm_audit"] is not None),
            "wrapper_only_extra_records": total_wrapper_only,
            "replaceable_default_extra_records": total_defaults,
            "dropped_bare_name_records": total_dropped_bare,
        },
        "output_audit_strict": {
            "emitted": len(strict_all_records),
            "confirmed": strict_audit_counts["confirmed"],
            "confirmed_in_reference": strict_cause_counts["confirmed:matches_locked_reference"],
            "confirmed_outside_reference": strict_audit_counts["confirmed"] - strict_cause_counts["confirmed:matches_locked_reference"],
            "unsubstantiated": strict_audit_counts["unsubstantiated"],
            "invalid": strict_audit_counts["invalid"],
            "no_hub_form": 0,
            "legacy_alias": 0,
            "unaudited": strict_audit_counts["unaudited"],
            "by_decision_reason_tag": dict(sorted(strict_cause_counts.items())),
            "confirmed_share": strict_audit_counts["confirmed"] / len(strict_all_records) if strict_all_records else 0.0,
            "invalid_share": strict_audit_counts["invalid"] / len(strict_all_records) if strict_all_records else 0.0,
            "unsubstantiated_share": strict_audit_counts["unsubstantiated"] / len(strict_all_records) if strict_all_records else 0.0,
        },
        "recall": recall_results,
        "table5_breakdown": {
            mode_name: table5_breakdown(em) for mode_name, em in modes.items()
        },
        "existing_9_comparison": comparison,
        "newly_recovered_relations_missed_by_all_9": newly_recovered_relations,
        "missed_reference_relations_strict": missed_relations,
        "non_reference_strict_records": audited_non_ref,
        "wrapper_only_records": [
            {"repo": repo, "type": key.split("::", 1)[0], "identity": key.split("::", 1)[1], "evidence": evs}
            for repo in repos
            for key, evs in per_repo[repo]["wrapper_only_emitted"].items()
        ],
    }

    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(result, indent=2, sort_keys=False) + "\n")

    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-dir", type=Path, help="Run standalone on a single repository directory")
    parser.add_argument(
        "--analysis-dir",
        type=Path,
        default=Path(__file__).resolve().parents[3] / "data/v2/exp005_study_analysis",
        help="Frozen EXP-2026-005 analysis directory",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=Path(__file__).resolve().parents[3] / "architecture-review/ast_baseline_results.json",
        help="Output JSON path for study evaluation",
    )
    args = parser.parse_args()

    if args.repo_dir:
        repo_root = args.repo_dir.resolve()
        rel_files = [
            p.relative_to(repo_root).as_posix()
            for p in repo_root.rglob("*")
            if p.is_file() and p.suffix in {".py", ".ipynb"}
        ]
        res = analyze_repository(repo_root, rel_files)
        print(json.dumps(res, indent=2))
        return

    res = evaluate_study(args.analysis_dir.resolve(), args.out_json.resolve())
    m = res["recall"]["strict"]["model"]
    d = res["recall"]["strict"]["dataset"]
    print(f"Parity: {res['parity_check']}")
    print(f"Runtime: {res['runtime']['wall_seconds_total']:.2f}s across {res['repositories']} repos "
          f"({res['runtime']['py_files_scanned']} .py, {res['runtime']['ipynb_files_scanned']} .ipynb)")
    print(f"Strict Model Recall:   {m['estimate']:.4f} ({f2(m['estimate'])}) "
          f"95% CI [{f2(m['ci_95'][0])}, {f2(m['ci_95'][1])}] Bounds [{f2(m['bounds'][0])}, {f2(m['bounds'][1])}]")
    print(f"Strict Dataset Recall: {d['estimate']:.4f} ({f2(d['estimate'])}) "
          f"95% CI [{f2(d['ci_95'][0])}, {f2(d['ci_95'][1])}] Bounds [{f2(d['bounds'][0])}, {f2(d['bounds'][1])}]")
    t5 = res["table5_breakdown"]["strict"]
    print("Table 5 (strict):", t5["all_relations"])
    for k, v in t5["where_written"].items():
        print(f"  {k}: {v['found_by_baseline']}/{v['relations']} (9 configs any: {v['found_by_any_9']})")
    print("Counts:", res["counts"])
    mw = res["recall"]["strict_plus_intrafile_wrapper"]["model"]
    dw = res["recall"]["strict_plus_intrafile_wrapper"]["dataset"]
    print(f"+Intrafile Wrapper: Model {mw['estimate']:.4f}, Dataset {dw['estimate']:.4f} (+{res['counts']['wrapper_only_extra_records']} records)")
    md = res["recall"]["strict_plus_replaceable_defaults"]["model"]
    dd = res["recall"]["strict_plus_replaceable_defaults"]["dataset"]
    print(f"+Replaceable Defaults: Model {md['estimate']:.4f}, Dataset {dd['estimate']:.4f} (+{res['counts']['replaceable_default_extra_records']} records)")


if __name__ == "__main__":
    main()
