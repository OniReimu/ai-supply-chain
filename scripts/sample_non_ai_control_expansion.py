#!/usr/bin/env python3
"""
Non-AI control expansion: select 70 additional non-AI Python OSS repos to
bring the control corpus from n=30 to n=100.

Reuses the same filter logic as the original manual-30 sampling
(see `data/non_ai_control/sample_manifest.json`). Same 800-candidate pool,
same ai/name/meta/manual exclusion lists, same 5-way rank-stratified design.

Outputs:
  data/non_ai_control/expansion70/non_ai_repos_70.txt
  data/non_ai_control/expansion70/sample_manifest.json

Seed: 20260422 (distinct from original 20260324 to avoid overlap).
"""

from __future__ import annotations

import csv
import json
import random
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
POOL = PROJECT_ROOT / "data" / "non_ai_control" / "candidate_pool" / "query_broad.jsonl"
MANUAL30 = PROJECT_ROOT / "data" / "non_ai_control" / "sample_non_ai_30.csv"
ORIG_MANIFEST = PROJECT_ROOT / "data" / "non_ai_control" / "sample_manifest.json"
OUT_DIR = PROJECT_ROOT / "data" / "non_ai_control" / "expansion70"
OUT_DIR.mkdir(parents=True, exist_ok=True)

SEED = 20260422
NEW_COUNT = 70
STRATA = 5


def load_pool():
    with open(POOL) as f:
        return [json.loads(line) for line in f]


def load_filters():
    with open(ORIG_MANIFEST) as f:
        m = json.load(f)
    return {
        "ai_terms": [t.lower() for t in m["ai_terms"]],
        "name_bad_tokens": [t.lower() for t in m["name_bad_tokens"]],
        "meta_terms": [t.lower() for t in m["meta_terms"]],
        "manual_exclude": set(m["manual_exclude"]),
    }


def load_already_selected():
    already = set()
    with open(MANUAL30) as f:
        for row in csv.DictReader(f):
            already.add(row["full_name"])
    return already


def is_ai_related(repo, filters) -> bool:
    """Reproduce the 800→336 filter logic."""
    desc = (repo.get("description") or "").lower()
    topics = [t.lower() for t in (repo.get("topics") or [])]
    full_name = repo.get("full_name", "")
    name = full_name.split("/", 1)[-1].lower() if "/" in full_name else full_name.lower()

    # ai_terms check: description contains any AI term
    if any(term in desc for term in filters["ai_terms"]):
        return True
    # topics check: any topic contains AI term
    topic_blob = " ".join(topics)
    if any(term in topic_blob for term in filters["ai_terms"]):
        return True
    # name_bad_tokens: split on non-alpha and check
    name_parts = set()
    buf = ""
    for ch in name:
        if ch.isalnum():
            buf += ch
        else:
            if buf:
                name_parts.add(buf)
                buf = ""
    if buf:
        name_parts.add(buf)
    if name_parts & set(filters["name_bad_tokens"]):
        return True
    return False


def is_meta_repo(repo, filters) -> bool:
    """Check meta_terms (tutorial/list/etc.)."""
    desc = (repo.get("description") or "").lower()
    topics = [t.lower() for t in (repo.get("topics") or [])]
    if any(term in desc for term in filters["meta_terms"]):
        return True
    if any(term in topic for term in filters["meta_terms"] for topic in topics):
        return True
    return False


def main():
    pool = load_pool()
    filters = load_filters()
    already = load_already_selected()

    # Filter
    survived = []
    for repo in pool:
        if repo["full_name"] in filters["manual_exclude"]:
            continue
        if is_ai_related(repo, filters):
            continue
        if is_meta_repo(repo, filters):
            continue
        survived.append(repo)

    # Sort by stars descending
    survived.sort(key=lambda r: -r["stargazers_count"])
    print(f"Pool: {len(pool)} → post-filter: {len(survived)}")

    # Take top-250 then 5-way stratify (50 per stratum)
    top = survived[:250]

    strata = [top[i * 50:(i + 1) * 50] for i in range(STRATA)]
    print(f"Top-250 split into 5 strata of {[len(s) for s in strata]}")

    # Remove already-selected 30 from each stratum
    eligible = []
    for s in strata:
        eligible.append([r for r in s if r["full_name"] not in already])
    print(f"After excluding already-selected 30: {[len(s) for s in eligible]}")

    # Sample 14 per stratum (5 × 14 = 70); if stratum short, take all
    rng = random.Random(SEED)
    per_stratum = NEW_COUNT // STRATA  # 14
    picks = []
    for i, s in enumerate(eligible):
        take = min(per_stratum, len(s))
        if take < per_stratum:
            print(f"  Stratum {i}: only {len(s)} available, taking all")
        chosen = rng.sample(s, take) if take > 0 else []
        picks.extend(chosen)

    # Top-off if we came up short
    if len(picks) < NEW_COUNT:
        remaining_pool = [r for s in eligible for r in s if r not in picks]
        rng.shuffle(remaining_pool)
        picks.extend(remaining_pool[:NEW_COUNT - len(picks)])

    picks = picks[:NEW_COUNT]
    print(f"Final pick: {len(picks)} repos")

    # Write outputs
    repos_txt = OUT_DIR / "non_ai_repos_70.txt"
    with open(repos_txt, "w") as f:
        for r in picks:
            f.write(r["full_name"] + "\n")
    print(f"Saved: {repos_txt}")

    csv_path = OUT_DIR / "sample_non_ai_70.csv"
    with open(csv_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["full_name", "stargazers_count", "description"])
        w.writeheader()
        for r in picks:
            w.writerow({
                "full_name": r["full_name"],
                "stargazers_count": r["stargazers_count"],
                "description": (r.get("description") or "")[:200],
            })
    print(f"Saved: {csv_path}")

    manifest = {
        "date": "2026-04-22",
        "seed": SEED,
        "target_size": NEW_COUNT,
        "filter": "Same as manual30 (ai_terms / name_bad_tokens / meta_terms / manual_exclude)",
        "sampling": "Same top-250 5-way rank-stratified design; 14 per stratum; excludes already-selected 30",
        "input_count": len(pool),
        "filtered_count": len(survived),
        "selected_count": len(picks),
        "selected_full_names": [r["full_name"] for r in picks],
        "per_stratum": [len(e) for e in eligible],
    }
    mpath = OUT_DIR / "sample_manifest.json"
    with open(mpath, "w") as f:
        json.dump(manifest, f, indent=2)
    print(f"Saved: {mpath}")


if __name__ == "__main__":
    main()
