#!/usr/bin/env python3
"""
Extract H2 marginal discoveries for precision audit (protocol §9).

Pipeline:
  - For each of 4 cap transitions (12→25, 25→50, 50→100, 100→nocap):
    - Diff artifact sets between the two caps
    - A "marginal discovery" = (repo, artifact_class, artifact_id) present under
      the looser cap but absent under the tighter cap
  - Sample 30 per transition (seed 20260422; stratified by class if possible)
  - Emit as JSONL + a flat annotation CSV ready for annotator input

Outputs:
  data/h2_precision_audit/marginal_discoveries.jsonl  — all marginal instances
  data/h2_precision_audit/sample_120.jsonl            — 30 × 4 sampled
  data/h2_precision_audit/annotation_sheet.csv        — human-/codex-readable
"""

from __future__ import annotations

import csv
import json
import random
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CAPS_DIR = PROJECT_ROOT / "data" / "caps_sensitivity"
OUT_DIR = PROJECT_ROOT / "data" / "h2_precision_audit"
OUT_DIR.mkdir(parents=True, exist_ok=True)

CAPS = ["cap12", "cap25", "cap50", "cap100", "nocap"]
TRANSITIONS = [("cap12", "cap25"), ("cap25", "cap50"),
               ("cap50", "cap100"), ("cap100", "nocap")]
SEED = 20260422
N_PER_TRANSITION = 30


def load_edges_for_cap(cap: str):
    """Return dict[repo] -> set[(class, id)] of artifact-class references."""
    path = CAPS_DIR / cap / "derived" / "repository_edges.jsonl"
    if not path.exists():
        # Try alternate location
        path = CAPS_DIR / cap / "derived" / "artifact_card_edges.jsonl"
        if not path.exists():
            return {}
    by_repo = defaultdict(set)
    with open(path) as f:
        for line in f:
            e = json.loads(line)
            repo = e.get("repo_full_name") or e.get("source_id")
            t_type = e.get("target_type")
            t_id = e.get("target_id")
            if repo and t_type and t_id:
                by_repo[repo].add((t_type, t_id))
    return dict(by_repo)


def load_file_signals_for_cap(cap: str):
    """For each cap, iterate raw_repos JSON to extract (repo, class, artifact_id) triples.

    Reads `file_signals[*].signals[model_ids|dataset_ids|...]`.
    """
    raw_dir = CAPS_DIR / cap / "raw"
    if not raw_dir.exists():
        return {}
    by_repo = defaultdict(set)
    for json_path in raw_dir.glob("*.json"):
        try:
            with open(json_path) as f:
                d = json.load(f)
        except Exception:
            continue
        repo = d.get("repo", {}).get("full_name")
        if not repo:
            continue
        for fs in (d.get("file_signals") or []):
            sigs = fs.get("signals") or {}
            for mid in sigs.get("model_ids", []) or []:
                by_repo[repo].add(("model", mid))
            for did in sigs.get("dataset_ids", []) or []:
                by_repo[repo].add(("dataset", did))
            for sp in sigs.get("service_providers", []) or []:
                by_repo[repo].add(("service", sp))
    return dict(by_repo)


def main():
    # Load artifact sets per cap
    print("Loading per-cap artifact sets...")
    per_cap = {cap: load_file_signals_for_cap(cap) for cap in CAPS}
    for cap in CAPS:
        n_repos = len(per_cap[cap])
        n_artifacts = sum(len(v) for v in per_cap[cap].values())
        print(f"  {cap}: {n_repos} repos, {n_artifacts} total (repo, class, id) instances")

    # For each transition, compute marginal discoveries
    rng = random.Random(SEED)
    all_marginals = []
    sampled_all = []
    for tighter, looser in TRANSITIONS:
        tighter_set = per_cap.get(tighter, {})
        looser_set = per_cap.get(looser, {})
        marginals = []
        for repo, looser_items in looser_set.items():
            tighter_items = tighter_set.get(repo, set())
            diff = looser_items - tighter_items
            for (cls, art_id) in diff:
                marginals.append({
                    "transition": f"{tighter}->{looser}",
                    "tighter": tighter,
                    "looser": looser,
                    "repo": repo,
                    "artifact_class": cls,
                    "artifact_id": art_id,
                })
        print(f"  {tighter} -> {looser}: {len(marginals)} marginal discoveries")
        all_marginals.extend(marginals)

        # Sample N_PER_TRANSITION, stratified by class if possible
        by_class = defaultdict(list)
        for m in marginals:
            by_class[m["artifact_class"]].append(m)
        per_class = max(1, N_PER_TRANSITION // max(1, len(by_class)))
        sampled = []
        for cls, items in by_class.items():
            take = min(per_class, len(items))
            sampled.extend(rng.sample(items, take))
        # Top off from remainder to reach N_PER_TRANSITION
        if len(sampled) < N_PER_TRANSITION:
            remainder = [m for m in marginals if m not in sampled]
            rng.shuffle(remainder)
            sampled.extend(remainder[:N_PER_TRANSITION - len(sampled)])
        sampled_all.extend(sampled[:N_PER_TRANSITION])

    # Save all marginal discoveries (full record for reference)
    with open(OUT_DIR / "marginal_discoveries.jsonl", "w") as f:
        for m in all_marginals:
            f.write(json.dumps(m) + "\n")

    # Save the 30 × 4 = 120 sampled items for annotation
    with open(OUT_DIR / "sample_120.jsonl", "w") as f:
        for m in sampled_all:
            f.write(json.dumps(m) + "\n")

    # Annotation CSV (RIN + Codex both read this)
    with open(OUT_DIR / "annotation_sheet.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=[
            "instance_id", "transition", "repo", "artifact_class", "artifact_id",
            "annotator_a_label", "annotator_a_reason",
            "annotator_b_label", "annotator_b_reason",
        ])
        w.writeheader()
        for i, m in enumerate(sampled_all, 1):
            w.writerow({
                "instance_id": f"h2m-{i:03d}",
                "transition": m["transition"],
                "repo": m["repo"],
                "artifact_class": m["artifact_class"],
                "artifact_id": m["artifact_id"],
                "annotator_a_label": "",  # TRUE / FALSE / AMBIGUOUS
                "annotator_a_reason": "",
                "annotator_b_label": "",
                "annotator_b_reason": "",
            })

    print(f"\nSaved:")
    print(f"  {OUT_DIR / 'marginal_discoveries.jsonl'} ({len(all_marginals)} total)")
    print(f"  {OUT_DIR / 'sample_120.jsonl'} ({len(sampled_all)} sampled)")
    print(f"  {OUT_DIR / 'annotation_sheet.csv'}")

    # Class distribution summary
    from collections import Counter
    dist = Counter((m["transition"], m["artifact_class"]) for m in sampled_all)
    print("\n=== SAMPLED DISTRIBUTION (transition × class) ===")
    for (t, cls), n in sorted(dist.items()):
        print(f"  {t:<18} {cls:<10} {n}")


if __name__ == "__main__":
    main()
