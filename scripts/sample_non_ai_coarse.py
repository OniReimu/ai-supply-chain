#!/usr/bin/env python3
"""
Phase-2 non-AI coarse pass: take ALL remaining post-filter non-AI candidates
(excluding already-crawled manual-30 + expansion-70 = 99) and prep a coarse
scan list for `collect-batch --skip-hf-enrichment`.

Goal: grow non-AI coarse sample from n=99 (validated) to n~365
(coarse-but-filtered), strengthening AI-vs-generic comparison against
"sample size" reviewer attacks.

Also applies an updated filter that catches `paddle` (missed before and
leaked PaddleDetection).

Output:
  data/non_ai_control/coarse/non_ai_repos_coarse.txt  (uncrawled subset)
  data/non_ai_control/coarse/sample_manifest.json
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
POOL = PROJECT_ROOT / "data" / "non_ai_control" / "candidate_pool" / "query_broad.jsonl"
MANIFEST = PROJECT_ROOT / "data" / "non_ai_control" / "sample_manifest.json"
MANUAL30_CSV = PROJECT_ROOT / "data" / "non_ai_control" / "sample_non_ai_30.csv"
EXPANSION_CSV = PROJECT_ROOT / "data" / "non_ai_control" / "expansion70" / "sample_non_ai_70.csv"
OUT_DIR = PROJECT_ROOT / "data" / "non_ai_control" / "coarse"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def load_pool():
    with open(POOL) as f:
        return [json.loads(line) for line in f]


def load_filters():
    with open(MANIFEST) as f:
        m = json.load(f)
    # Add `paddle` to name_bad_tokens — previously missed (PaddleDetection leak)
    name_bad = [t.lower() for t in m["name_bad_tokens"]] + ["paddle"]
    return {
        "ai_terms": [t.lower() for t in m["ai_terms"]] + ["paddle"],
        "name_bad_tokens": name_bad,
        "meta_terms": [t.lower() for t in m["meta_terms"]],
        "manual_exclude": set(m["manual_exclude"]) | {"PaddlePaddle/PaddleDetection"},
    }


def load_already_crawled():
    s = set()
    for p in [MANUAL30_CSV, EXPANSION_CSV]:
        if p.exists():
            with open(p) as f:
                for row in csv.DictReader(f):
                    s.add(row["full_name"])
    return s


def is_ai_related(repo, filters):
    desc = (repo.get("description") or "").lower()
    topics = [t.lower() for t in (repo.get("topics") or [])]
    full_name = repo.get("full_name", "")
    name = full_name.split("/", 1)[-1].lower() if "/" in full_name else full_name.lower()
    if any(t in desc for t in filters["ai_terms"]):
        return True
    topic_blob = " ".join(topics)
    if any(t in topic_blob for t in filters["ai_terms"]):
        return True
    parts = set()
    buf = ""
    for ch in name:
        if ch.isalnum():
            buf += ch
        else:
            if buf:
                parts.add(buf)
                buf = ""
    if buf:
        parts.add(buf)
    if parts & set(filters["name_bad_tokens"]):
        return True
    return False


def is_meta(repo, filters):
    desc = (repo.get("description") or "").lower()
    topics = [t.lower() for t in (repo.get("topics") or [])]
    if any(t in desc for t in filters["meta_terms"]):
        return True
    if any(t in tp for t in filters["meta_terms"] for tp in topics):
        return True
    return False


def main():
    pool = load_pool()
    filters = load_filters()
    already = load_already_crawled()

    survived = []
    for r in pool:
        if r["full_name"] in filters["manual_exclude"]:
            continue
        if is_ai_related(r, filters):
            continue
        if is_meta(r, filters):
            continue
        survived.append(r)

    # Sort by stars descending (consistent with earlier design)
    survived.sort(key=lambda r: -r["stargazers_count"])

    # Exclude already-crawled
    remaining = [r for r in survived if r["full_name"] not in already]

    print(f"Pool: {len(pool)}")
    print(f"Post-filter (with paddle fix): {len(survived)}")
    print(f"Already crawled: {len(already)}")
    print(f"Remaining for coarse pass: {len(remaining)}")

    # Save
    list_path = OUT_DIR / "non_ai_repos_coarse.txt"
    with open(list_path, "w") as f:
        for r in remaining:
            f.write(r["full_name"] + "\n")

    manifest = {
        "date": "2026-04-22",
        "pool_size": len(pool),
        "post_filter": len(survived),
        "already_crawled": len(already),
        "coarse_targets": len(remaining),
        "total_final": len(already) + len(remaining),
        "filter_update": "Added 'paddle' to ai_terms + name_bad_tokens (PaddleDetection leak fix)",
        "crawler_args": "--full-scan --skip-hf-enrichment --skip-existing --continue-on-error --repo-timeout-seconds 300",
    }
    (OUT_DIR / "sample_manifest.json").write_text(json.dumps(manifest, indent=2))

    print(f"\nSaved: {list_path}")
    print(f"Final non-AI corpus if all succeed: {len(already) + len(remaining)}")


if __name__ == "__main__":
    main()
