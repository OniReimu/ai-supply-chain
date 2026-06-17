#!/usr/bin/env python3
"""
H3 pair builder — combines card_side + code_side + alias_map into per-(repo, artifact)
comparison rows ready for 5-category labeling.

Unit of divergence (per pilot addendum): (repo × artifact identity).

For each repo in sample, build the union set of artifact identities observed on EITHER side:
  - card side: card_id, declared_base_models, declared_datasets, declared_eval_datasets
  - code side: artifact_id (only from file_kind ∈ {code, config}; primary scope)

For each (repo × canonical_artifact_id):
  - on_card_side: source of evidence (card_id | base_model | declared_dataset | eval_dataset | absent)
  - on_code_side: source of evidence (file_path list | absent)
  - is_in_example_only: flag if code evidence is only in `is_in_example_dir=True` files
  - is_in_test_only: flag if code evidence is only in `is_in_test_dir=True` files

Output: pairs.jsonl — one row per (repo × artifact) for labeler to consume.
"""

from __future__ import annotations

import argparse
import json
import os
from collections import defaultdict
from pathlib import Path


def canonicalize(raw: str) -> str:
    if not isinstance(raw, str):
        return ""
    return raw.strip().rstrip("/").strip()


def load_alias_map(path: Path) -> dict[tuple[str, str], dict]:
    """Key: (observed_id, artifact_type) → alias record."""
    out = {}
    if not path.exists():
        return out
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            out[(r["observed_id"], r["artifact_type"])] = r
    return out


def resolve_canonical(obs_id: str, a_type: str, alias_map: dict) -> tuple[str, list[str]]:
    key = (obs_id, a_type)
    if key in alias_map:
        am = alias_map[key]
        return am.get("canonical_id", obs_id), am.get("alias_chain", [obs_id])
    return canonicalize(obs_id), [canonicalize(obs_id)]


def load_card_side(path: Path):
    """Yield (repo, artifact_id, artifact_type, role).

    Codex fix #1: ALWAYS emit card_subject from card_id+card_type, even if
    HF resolution failed (status=error). Those subjects are still observed in
    artifact_card_edges.jsonl and belong in pairs as card-only evidence.
    Derived `declared_*` fields are only available on successful resolution.
    """
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            if r.get("_no_cards"):
                continue
            repo = r["repo_full_name"]
            card_id = r.get("card_id")
            card_type = r.get("card_type")
            # Always emit card_subject — observed via Tier B edge file
            if card_id and card_type in ("model", "dataset"):
                yield repo, card_id, card_type, "card_subject"
            # Declared_* fields only available on successful HF resolution
            if r.get("_resolution_status") != "ok":
                continue
            for bm in r.get("declared_base_models", []) or []:
                yield repo, bm, "model", "declared_base_model"
            for ds in r.get("declared_datasets", []) or []:
                yield repo, ds, "dataset", "declared_dataset"
            for ds in r.get("declared_eval_datasets", []) or []:
                yield repo, ds, "dataset", "declared_eval_dataset"


def load_code_side(path: Path, primary_scope_only: bool = True):
    """Yield (repo, artifact_id, artifact_type, file_path, flags_dict)."""
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            if r.get("_error"):
                continue
            if primary_scope_only and r.get("file_kind") not in ("code", "config"):
                continue
            yield (
                r["repo_full_name"],
                r.get("artifact_id"),
                r.get("artifact_type"),
                r.get("call_site"),
                {
                    "file_kind": r.get("file_kind"),
                    "is_in_test_dir": r.get("is_in_test_dir", False),
                    "is_in_example_dir": r.get("is_in_example_dir", False),
                    "is_in_wrapper_dir": r.get("is_in_wrapper_dir", False),
                },
            )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--card-side", required=True)
    ap.add_argument("--code-side", required=True)
    ap.add_argument("--alias-map", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument(
        "--include-non-primary",
        action="store_true",
        help=(
            "Include non-primary-scope code signals (docs, workflows, notebooks, other) in pairs. "
            "Codex fix #10: old `--include-docs` name was misleading — it widened to all non-primary kinds."
        ),
    )
    # Keep old name as deprecated alias for backward compat
    ap.add_argument("--include-docs", dest="include_non_primary", action="store_true",
                    help=argparse.SUPPRESS)
    args = ap.parse_args()

    alias_map = load_alias_map(Path(args.alias_map))

    # Per-repo: for each canonical artifact ID, collect card-side roles + code-side evidence
    per_repo: dict[str, dict[str, dict]] = defaultdict(lambda: defaultdict(lambda: {
        "card_roles": [],
        "card_observed_ids": [],
        "code_call_sites": [],
        "code_observed_ids": [],
        "code_flags": {"in_test_only": None, "in_example_only": None, "any_primary_scope": False},
        "alias_chain": [],
        "artifact_type": None,
    }))

    for repo, obs_id, a_type, role in load_card_side(Path(args.card_side)):
        canon, chain = resolve_canonical(obs_id, a_type, alias_map)
        entry = per_repo[repo][(canon, a_type)]
        entry["card_roles"].append(role)
        entry["card_observed_ids"].append(obs_id)
        entry["alias_chain"] = list(set(entry["alias_chain"]) | set(chain))
        entry["artifact_type"] = a_type

    for repo, obs_id, a_type, file_path, flags in load_code_side(Path(args.code_side), primary_scope_only=not args.include_non_primary):
        if not obs_id or not a_type:
            continue
        canon, chain = resolve_canonical(obs_id, a_type, alias_map)
        entry = per_repo[repo][(canon, a_type)]
        entry["code_call_sites"].append({
            "file": file_path,
            **{k: v for k, v in flags.items() if k != "file_kind"},
            "file_kind": flags.get("file_kind"),
        })
        entry["code_observed_ids"].append(obs_id)
        entry["alias_chain"] = list(set(entry["alias_chain"]) | set(chain))
        entry["artifact_type"] = a_type

    # Aggregate flags
    pairs = []
    for repo, artifacts in per_repo.items():
        for (canon, a_type), entry in artifacts.items():
            sites = entry["code_call_sites"]
            if sites:
                only_test = all(s.get("is_in_test_dir") for s in sites)
                only_example = all(s.get("is_in_example_dir") for s in sites)
                only_wrapper = all(s.get("is_in_wrapper_dir") for s in sites)
                # Codex fix #2: primary evidence must exclude wrapper shims too (protocol §2.2)
                has_primary = any(
                    not s.get("is_in_test_dir")
                    and not s.get("is_in_example_dir")
                    and not s.get("is_in_wrapper_dir")
                    for s in sites
                )
            else:
                only_test = False
                only_example = False
                only_wrapper = False
                has_primary = False
            pairs.append({
                "repo_full_name": repo,
                "canonical_id": canon,
                "artifact_type": a_type,
                "card_roles": sorted(set(entry["card_roles"])),
                "card_observed_ids": sorted(set(entry["card_observed_ids"])),
                "code_call_sites": sites,
                "code_observed_ids": sorted(set(entry["code_observed_ids"])),
                "alias_chain": sorted(set(entry["alias_chain"])),
                "on_card_side": len(entry["card_roles"]) > 0,
                "on_code_side": len(sites) > 0,
                "code_only_in_test": only_test,
                "code_only_in_example": only_example,
                "code_only_in_wrapper": only_wrapper,
                "code_has_primary_evidence": has_primary,
            })

    # Sort by repo, then by artifact id
    pairs.sort(key=lambda p: (p["repo_full_name"], p["canonical_id"], p["artifact_type"]))

    out_path = Path(args.out)
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    with open(tmp, "w") as f:
        for p in pairs:
            f.write(json.dumps(p, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, out_path)

    # Summary
    from collections import Counter
    n_pairs = len(pairs)
    both = sum(1 for p in pairs if p["on_card_side"] and p["on_code_side"])
    card_only = sum(1 for p in pairs if p["on_card_side"] and not p["on_code_side"])
    code_only = sum(1 for p in pairs if not p["on_card_side"] and p["on_code_side"])
    repos_with_pairs = len({p["repo_full_name"] for p in pairs})
    per_repo_pair_count = Counter(p["repo_full_name"] for p in pairs)

    summary = {
        "card_side": args.card_side,
        "code_side": args.code_side,
        "alias_map": args.alias_map,
        "primary_scope_only": not args.include_non_primary,
        "pairs": n_pairs,
        "both_sides": both,
        "card_only": card_only,
        "code_only": code_only,
        "repos_with_pairs": repos_with_pairs,
        "per_repo_pair_count_distribution": {
            "min": min(per_repo_pair_count.values()) if per_repo_pair_count else 0,
            "max": max(per_repo_pair_count.values()) if per_repo_pair_count else 0,
            "mean": round(sum(per_repo_pair_count.values()) / max(1, len(per_repo_pair_count)), 1),
        },
        "note": "pairs.jsonl is the input to 5-category labeling. Each row = one (repo × artifact identity).",
    }
    print(json.dumps(summary, indent=2))

    log_path = out_path.parent / "pairs_log.json"
    tmp = log_path.with_suffix(log_path.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(summary, f, indent=2)
    os.replace(tmp, log_path)


if __name__ == "__main__":
    main()
