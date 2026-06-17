#!/usr/bin/env python3
"""
H3 code-side extraction (protocol §2.2, pilot v0.1).

Strategy: reshape Tier B file_signals rather than re-run AST (Tier B already ran
a code scan on the 1000 repos; repeating it for H3 would rerun Tier A/B, which is
explicitly forbidden by data_catalog.md invariant #1).

Tier B limitations surfaced here (to be disclosed in Threats to Validity):
  - file_signals captures model_ids / dataset_ids at FILE granularity, not
    line-number / function. We set `line_number=None` and `function=None` for
    records derived from Tier B. Full-run decision pending: re-AST-pass the 91
    dual-signal repos for line+function, or accept file-level granularity.

  - file_signals was collected across all scanned files regardless of kind.
    H3 code-side should scope to Python call sites (Pass A) + config files
    (Pass B). We filter out markdown / rst / workflow YAML / notebooks here.

Scope exclusion flags (protocol §2.2):
  is_in_test_dir      path matches `/tests/|/test_|_test\\.py|conftest\\.py`
  is_in_example_dir   path matches `/examples/|/demo/|/notebooks/`
  is_in_wrapper_dir   path matches `/wrappers/|/compat/`

Output: <outdir>/code_side.jsonl, one record per (repo, file, artifact_id).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TIER_B_RAW_DIR = PROJECT_ROOT / "data" / "tier_b" / "raw_repos_round12_full"

TEST_RE = re.compile(r"(^|/)(tests?|test_|conftest\.py$)|_test\.py$")
EXAMPLE_RE = re.compile(r"(^|/)(examples?|demo|demos|notebooks?|samples?)(/|$)")
# Codex fix #7: drop `legacy` — protocol §2.2 only excludes wrappers/** and compat/**
WRAPPER_RE = re.compile(r"(^|/)(wrappers?|compat)(/|$)")
WORKFLOW_RE = re.compile(r"^\.github/workflows/")
DOC_EXTS = (".md", ".mdx", ".rst", ".txt", ".html")
NOTEBOOK_EXTS = (".ipynb",)
CONFIG_EXTS = (".yaml", ".yml", ".toml", ".json", ".cfg", ".ini", ".conf")
CODE_EXTS = (".py",)


def classify_file(path: str) -> str:
    """Return one of: code | config | workflow | docs | notebook | other."""
    p = path.lower()
    if WORKFLOW_RE.match(path):
        return "workflow"
    if p.endswith(CODE_EXTS):
        return "code"
    if p.endswith(NOTEBOOK_EXTS):
        return "notebook"
    if p.endswith(DOC_EXTS):
        return "docs"
    if p.endswith(CONFIG_EXTS):
        return "config"
    return "other"


def path_flags(path: str) -> dict:
    return {
        "is_in_test_dir": bool(TEST_RE.search(path)),
        "is_in_example_dir": bool(EXAMPLE_RE.search(path)),
        "is_in_wrapper_dir": bool(WRAPPER_RE.search(path)),
    }


def atomic_write_jsonl(path: Path, records):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def atomic_write_json(path: Path, obj):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load_sample(path: Path):
    rows = []
    with open(path) as f:
        for row in csv.DictReader(f):
            rows.append({"full_name": row["full_name"], "type": row.get("type", "")})
    return rows


def repo_json_path(full_name: str) -> Path:
    return TIER_B_RAW_DIR / (full_name.replace("/", "__") + ".json")


def extract_code_side_for_repo(full_name: str, repo_type: str) -> list[dict]:
    raw_path = repo_json_path(full_name)
    if not raw_path.exists():
        return [{
            "repo_full_name": full_name,
            "repo_type": repo_type,
            "_error": "tier_b_raw_missing",
            "_raw_path": str(raw_path),
        }]

    with open(raw_path) as f:
        d = json.load(f)

    out = []
    fs_list = d.get("file_signals") or []
    for fs in fs_list:
        path = fs.get("path", "")
        sigs = fs.get("signals") or {}
        model_ids = sigs.get("model_ids") or []
        dataset_ids = sigs.get("dataset_ids") or []
        if not model_ids and not dataset_ids:
            continue

        kind = classify_file(path)
        flags = path_flags(path)
        extraction_source = {
            "code": "code_literal",
            "config": "config",
            "workflow": "workflow_file",
            "docs": "docs",
            "notebook": "notebook",
            "other": "other",
        }[kind]

        for mid in model_ids:
            out.append({
                "repo_full_name": full_name,
                "repo_type": repo_type,
                "call_site": path,
                "line_number": None,
                "function": None,
                "artifact_type": "model",
                "artifact_id": mid,
                "file_kind": kind,
                "extraction_source": extraction_source,
                **flags,
                "_tier_b_granularity": "file_level",
            })
        for did in dataset_ids:
            out.append({
                "repo_full_name": full_name,
                "repo_type": repo_type,
                "call_site": path,
                "line_number": None,
                "function": None,
                "artifact_type": "dataset",
                "artifact_id": did,
                "file_kind": kind,
                "extraction_source": extraction_source,
                **flags,
                "_tier_b_granularity": "file_level",
            })
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", required=True)
    ap.add_argument("--outdir", required=True)
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    sample = load_sample(Path(args.sample))
    print(f"Code-side extraction on {len(sample)} repos", file=sys.stderr)

    all_records = []
    per_repo_stats = {}
    for row in sample:
        recs = extract_code_side_for_repo(row["full_name"], row["type"])
        all_records.extend(recs)
        ok = [r for r in recs if not r.get("_error")]
        per_repo_stats[row["full_name"]] = {
            "type": row["type"],
            "record_count": len(ok),
            "files_with_signal": len({r["call_site"] for r in ok}),
            "model_ids": len({r["artifact_id"] for r in ok if r.get("artifact_type") == "model"}),
            "dataset_ids": len({r["artifact_id"] for r in ok if r.get("artifact_type") == "dataset"}),
            "tier_b_missing": any(r.get("_error") == "tier_b_raw_missing" for r in recs),
        }

    atomic_write_jsonl(outdir / "code_side.jsonl", all_records)

    # File-kind distribution (§2.2 scope check)
    from collections import Counter
    kind_dist = Counter(r.get("file_kind") for r in all_records if not r.get("_error"))
    flag_dist = {
        "is_in_test_dir": sum(1 for r in all_records if r.get("is_in_test_dir")),
        "is_in_example_dir": sum(1 for r in all_records if r.get("is_in_example_dir")),
        "is_in_wrapper_dir": sum(1 for r in all_records if r.get("is_in_wrapper_dir")),
    }

    summary = {
        "sample": str(args.sample),
        "outdir": str(outdir),
        "repo_count": len(sample),
        "total_records": len(all_records),
        "per_repo_stats": per_repo_stats,
        "file_kind_distribution": dict(kind_dist),
        "scope_exclusion_flag_counts": flag_dist,
        "notes": [
            "line_number and function set to None — Tier B file-signal granularity",
            "Full-run decision: either (a) rebuild AST extractor for line+function, or (b) keep file-level and disclose in Threats",
            "file_kind filter for primary H3 claim: keep code+config; workflow+docs+notebook+other reported separately",
        ],
    }
    atomic_write_json(outdir / "code_extract_log.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
