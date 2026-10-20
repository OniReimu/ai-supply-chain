#!/usr/bin/env python3
"""
H3 temporal alignment sensitivity (protocol §5).

Assess whether card-code divergence reflects card updates after the repository
was last updated rather than disagreement between contemporaneous artifacts.

Protocol:
  1. For each card, use `card_last_modified` (already captured).
  2. For each repo, read `pushed_at` from Tier B raw repo JSON.
  3. Restrict divergence claim to pairs where (repo_pushed - window) <=
     card_last_modified <= (repo_pushed + window).
  4. Report divergence rate at windows ±7 / ±30 / ±60 / ±180 days.

Outputs:
  data/h3_card_code_divergence/full/temporal_drift.json
  paper/tables/h3_temporal_sensitivity.tex
"""

from __future__ import annotations

import csv
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import NormalDist

PROJECT_ROOT = Path(__file__).resolve().parent.parent
H3_DIR = PROJECT_ROOT / "data" / "h3_card_code_divergence" / "full"
TIER_B_RAW = PROJECT_ROOT / "data" / "tier_b" / "raw_repos_round12_full"
TABLE_DIR = PROJECT_ROOT / "paper" / "tables"

WINDOWS_DAYS = [7, 30, 60, 180]


def wilson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    k = max(0, min(k, n))
    z = NormalDist().inv_cdf(1 - alpha / 2)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    inner = p * (1 - p) / n + z * z / (4 * n * n)
    half = z * math.sqrt(max(0.0, inner)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def parse_ts(s: str) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None


def main():
    # Load repo pushed_at from Tier B raw
    repo_pushed = {}
    for raw in TIER_B_RAW.glob("*.json"):
        try:
            with open(raw) as f:
                d = json.load(f)
        except Exception:
            continue
        repo = d.get("repo", {})
        full_name = repo.get("full_name")
        pushed = parse_ts(repo.get("pushed_at") or "")
        if full_name and pushed:
            repo_pushed[full_name] = pushed

    # Load card timestamps (from card_side.jsonl)
    card_ts_by_repo_artifact: dict[tuple[str, str, str], datetime] = {}
    with open(H3_DIR / "card_side.jsonl") as f:
        for line in f:
            r = json.loads(line)
            if r.get("_no_cards") or r.get("_resolution_status") != "ok":
                continue
            lm = parse_ts(r.get("card_last_modified") or "")
            if lm is None:
                continue
            # Key by (repo, card_id, card_type) — we care about the card subject
            key = (r["repo_full_name"], r.get("card_id", ""), r.get("card_type", ""))
            # If multiple records (e.g., derived fields), keep the latest
            if key not in card_ts_by_repo_artifact or lm > card_ts_by_repo_artifact[key]:
                card_ts_by_repo_artifact[key] = lm

    # Load final labels
    labels = []
    with open(H3_DIR / "labels_final.csv") as f:
        for row in csv.DictReader(f):
            labels.append(row)

    # Map each label row to a card timestamp when possible.
    # Strategy: a pair has card-side evidence if label is exact/alias OR on_card_side true.
    # Use the repo's cards -- pick the one that matches canonical_id OR any card for that repo.
    # For simplicity: we treat a pair as "card-timestamped" if the canonical_id has a card we fetched.
    repo_cards: dict[str, list[tuple[str, str, datetime]]] = defaultdict(list)
    for (repo, cid, ctype), ts in card_ts_by_repo_artifact.items():
        repo_cards[repo].append((cid, ctype, ts))

    # Compute divergence at each window
    windows = {}
    for d_days in WINDOWS_DAYS:
        delta = timedelta(days=d_days)
        included = []  # pairs included in this window
        divergent = 0
        for row in labels:
            fn = row["repo_full_name"]
            cid = row["canonical_id"]
            ctype = row["artifact_type"]
            pushed = repo_pushed.get(fn)
            if pushed is None:
                continue
            # Find card timestamp: prefer exact canonical-id match, else any card for repo
            ts = None
            for c_id, c_type, c_ts in repo_cards.get(fn, []):
                if c_id == cid and c_type == ctype:
                    ts = c_ts
                    break
            if ts is None:
                # Fallback: if pair is on_card_side and any card exists, use most recent
                if repo_cards.get(fn):
                    ts = max(ct for _, _, ct in repo_cards[fn])
            if ts is None:
                continue  # cannot align
            # In-window check
            if pushed - delta <= ts <= pushed + delta:
                included.append(row)
                if row["label"] in ("missing", "ambiguous"):
                    divergent += 1

        n_in = len(included)
        n_total = sum(1 for row in labels if repo_pushed.get(row["repo_full_name"]) and repo_cards.get(row["repo_full_name"]))
        div_lo, div_hi = wilson_ci(divergent, n_in)
        windows[f"{d_days}d"] = {
            "window_days": d_days,
            "pairs_in_window": n_in,
            "pairs_eligible": n_total,
            "divergent": divergent,
            "divergence_rate": (divergent / n_in) if n_in else 0.0,
            "divergence_ci_95": [div_lo, div_hi],
            "coverage_fraction": (n_in / n_total) if n_total else 0.0,
        }

    # Also compute baseline (no window restriction)
    all_labels = labels
    all_div = sum(1 for r in all_labels if r["label"] in ("missing", "ambiguous"))
    baseline_lo, baseline_hi = wilson_ci(all_div, len(all_labels))
    windows["no_window"] = {
        "window_days": None,
        "pairs_in_window": len(all_labels),
        "divergent": all_div,
        "divergence_rate": all_div / max(1, len(all_labels)),
        "divergence_ci_95": [baseline_lo, baseline_hi],
    }

    out = {
        "protocol": "H3 temporal alignment sensitivity (§5)",
        "windows": windows,
        "repos_with_pushed_at": len(repo_pushed),
        "repos_with_cards": len(repo_cards),
        "card_record_count": len(card_ts_by_repo_artifact),
        "interpretation": (
            "If divergence rate is stable across windows, temporal drift is NOT "
            "driving H3 — disagreement is genuine, not an artifact of async updates."
        ),
    }
    (H3_DIR / "temporal_drift.json").write_text(json.dumps(out, indent=2))
    print(f"Saved: {H3_DIR / 'temporal_drift.json'}")

    # LaTeX table
    lines = [
        r"% H3 temporal alignment sensitivity",
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{H3 divergence rate under restrictive temporal alignment between "
        r"repository snapshot (\texttt{pushed\_at}) and HuggingFace card "
        r"\texttt{lastModified}. Stable divergence across windows rules out async "
        r"updates as the primary driver.}",
        r"\label{tab:h3-temporal-sensitivity}",
        r"\small",
        r"\begin{tabular}{lrrr}",
        r"\toprule",
        r"Window & Pairs in-window & Coverage & Divergence rate [95\% CI] \\",
        r"\midrule",
    ]
    for d_days in WINDOWS_DAYS:
        w = windows[f"{d_days}d"]
        rate = w["divergence_rate"] * 100
        ci = w["divergence_ci_95"]
        cov = w.get("coverage_fraction", 0) * 100
        lines.append(
            f"$\\pm${d_days} days & {w['pairs_in_window']} & {cov:.1f}\\% & "
            f"{rate:.1f}\\% [{ci[0]*100:.1f}, {ci[1]*100:.1f}] \\\\"
        )
    w = windows["no_window"]
    rate = w["divergence_rate"] * 100
    ci = w["divergence_ci_95"]
    lines.append(r"\midrule")
    lines.append(
        f"\\textbf{{No window (baseline)}} & {w['pairs_in_window']} & 100.0\\% & "
        f"\\textbf{{{rate:.1f}\\% [{ci[0]*100:.1f}, {ci[1]*100:.1f}]}} \\\\"
    )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    tex_path = TABLE_DIR / "h3_temporal_sensitivity.tex"
    tex_path.write_text("\n".join(lines) + "\n")
    print(f"Saved: {tex_path}")

    # Print summary
    print("\n=== H3 temporal sensitivity ===")
    print(f"{'window':<18} {'in_win':<8} {'cov':<8} {'div_rate':<10}")
    for d in WINDOWS_DAYS:
        w = windows[f"{d}d"]
        print(f"  ±{d} days{'':<10} {w['pairs_in_window']:<8} "
              f"{w.get('coverage_fraction', 0)*100:5.1f}%  "
              f"{w['divergence_rate']*100:5.1f}% [{w['divergence_ci_95'][0]*100:4.1f}, {w['divergence_ci_95'][1]*100:4.1f}]")
    w = windows["no_window"]
    print(f"  baseline (all){'':<5} {w['pairs_in_window']:<8} {'100.0%':<8} "
          f"{w['divergence_rate']*100:5.1f}% [{w['divergence_ci_95'][0]*100:4.1f}, {w['divergence_ci_95'][1]*100:4.1f}]")


if __name__ == "__main__":
    main()
