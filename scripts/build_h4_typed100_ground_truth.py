"""Build per-repo ground-truth artifact dict for typed-100, sourced from
Tier B repo_metrics (Tier C-validated extractor outputs). Methodology
parity with Sample-30: same extractor, same validation chain.

Outputs: data/tool_baseline_typed100/ground_truth.jsonl
"""
from __future__ import annotations

import json
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"
TIER_B_METRICS = DATA_DIR / "tier_b" / "derived_round12_full" / "repo_metrics.jsonl"
TYPED100_JSONL = DATA_DIR / "h4_ai_native_baselines" / "results_by_repo_typed100.jsonl"
OUT_PATH = DATA_DIR / "tool_baseline_typed100" / "ground_truth.jsonl"


def artifact_ground_truth(row: dict) -> dict[str, bool]:
    """Same definition as run_tool_baselines.py:300 for parity with Sample-30."""
    return {
        "package": (row.get("package_dependency_count") or 0) > 0,
        "model": bool(row.get("uses_models")),
        "dataset": bool(row.get("uses_datasets")),
        "service": bool(row.get("uses_services")),
        "runtime": bool(row.get("uses_runtime")),
        "workflow": bool(row.get("uses_workflows")),
        "evaluation": (row.get("evaluation_dataset_ids_count") or 0) > 0
        or (row.get("cards_with_evaluation_section_count") or 0) > 0,
    }


def main() -> None:
    tier_b: dict[str, dict] = {}
    with TIER_B_METRICS.open() as fh:
        for line in fh:
            d = json.loads(line)
            tier_b[d["full_name"]] = d

    typed100: list[str] = []
    with TYPED100_JSONL.open() as fh:
        for line in fh:
            typed100.append(json.loads(line)["full_name"])

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    n_per_class = {k: 0 for k in ["package", "model", "dataset", "service", "runtime", "workflow", "evaluation"]}
    with OUT_PATH.open("w", encoding="utf-8") as fh:
        for full_name in typed100:
            row = tier_b[full_name]
            gt = artifact_ground_truth(row)
            fh.write(json.dumps({"full_name": full_name, "ground_truth": gt}, sort_keys=True) + "\n")
            for k, v in gt.items():
                if v:
                    n_per_class[k] += 1

    print(f"Wrote {OUT_PATH} ({len(typed100)} repos)")
    print(f"Ground-truth class distribution (n=100):")
    for k in ["package", "model", "dataset", "service", "runtime", "workflow", "evaluation"]:
        print(f"  {k}: {n_per_class[k]}/100")


if __name__ == "__main__":
    main()
