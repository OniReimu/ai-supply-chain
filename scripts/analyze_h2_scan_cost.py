#!/usr/bin/env python3
"""
R5 (reviewer Q5): resource cost per H2 scan budget.

The reviewer asks for wall-clock and resource cost per scan budget, and how
practical budget limits affect undercounting. We recover both from the existing
caps-sensitivity artifacts (no re-run):

  - resource cost driver: mean source files scanned per repo + mean HuggingFace
    resolutions (model+dataset IDs) per repo, per cap. These are the two knobs
    (--max-source-files, --max-hf-items) and the dominant network/IO units.
  - amortized wall-clock: span of raw per-repo JSON mtimes / n_repos (each repo's
    JSON is written when its collection finishes).

Output: data/caps_sensitivity/scan_cost_summary.json
"""
import json, statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAPS = ROOT / "data/caps_sensitivity"
MODES = [("cap12", "12/3"), ("cap25", "25/10"), ("cap50", "50/50"),
         ("cap100", "100/100"), ("nocap", "no-cap")]


def mean(xs):
    return round(statistics.mean(xs), 1) if xs else None


def main():
    rows = []
    for mode, label in MODES:
        rm = CAPS / mode / "derived" / "repo_metrics.jsonl"
        raw = CAPS / mode / "raw"
        recs = [json.loads(l) for l in open(rm)] if rm.exists() else []
        files = [r.get("files_scanned_count", 0) for r in recs]
        hf = [r.get("model_ids_count", 0) + r.get("dataset_ids_count", 0) for r in recs]
        # amortized wall-clock from raw JSON mtimes
        mtimes = sorted(p.stat().st_mtime for p in raw.glob("*.json")) if raw.exists() else []
        span = (mtimes[-1] - mtimes[0]) if len(mtimes) > 1 else 0.0
        n = len(recs)
        rows.append({
            "mode": label,
            "n_repos": n,
            "mean_files_scanned": mean(files),
            "mean_hf_resolutions": mean(hf),
            "wallclock_total_s": round(span, 1),
            "wallclock_per_repo_s": round(span / n, 1) if n else None,
        })
    out = {"per_budget": rows}
    (CAPS / "scan_cost_summary.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
