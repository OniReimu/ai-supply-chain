"""Tier-C validation scoring with per-class precision, recall, F1, and 95% Wilson CIs.

Usage:
    python3 score_validation_tier_c.py

Reads from: data/validation_sample_tier_c_top2000_v1/
Writes to:  tables/validation_tier_c_table.tex
            data/validation_sample_tier_c_top2000_v1/annotation_summary_v2.json
"""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
VALIDATION_DIR = PROJECT_DIR / "data" / "validation_sample_tier_c_top2000_v1"
TABLE_DIR = PROJECT_DIR / "paper" / "tables"

ARTIFACT_CLASSES = [
    ("model", "Model"),
    ("dataset", "Dataset"),
    ("service", "Service"),
    ("runtime_image", "Runtime"),
    ("workflow", "Workflow"),
    ("evaluation_artifact", "Evaluation"),
]

MISS_COLUMNS = {
    "model": "missed_models",
    "dataset": "missed_datasets",
    "service": "missed_services",
    "runtime_image": "missed_runtime",
    "workflow": "missed_workflows",
    "evaluation_artifact": "missed_evaluation_artifacts",
}


def wilson_ci(successes: int, trials: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for binomial proportion (95% CI by default)."""
    if trials == 0:
        return (0.0, 0.0)
    p_hat = successes / trials
    denom = 1 + z * z / trials
    center = (p_hat + z * z / (2 * trials)) / denom
    spread = z * math.sqrt(p_hat * (1 - p_hat) / trials + z * z / (4 * trials * trials)) / denom
    lo = max(0.0, center - spread)
    hi = min(1.0, center + spread)
    return (lo, hi)


def load_positive_candidates() -> list[dict]:
    path = VALIDATION_DIR / "positive_candidates.csv"
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_file_slices() -> list[dict]:
    path = VALIDATION_DIR / "file_slices.csv"
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def compute_precision_by_class(rows: list[dict]) -> dict:
    results = {}
    for key, _ in ARTIFACT_CLASSES:
        class_rows = [r for r in rows if r.get("target_type") == key]
        labeled = [r for r in class_rows if r.get("annotation_status") == "done"]
        tp = sum(1 for r in labeled if r.get("gold_label") == "true")
        fp = sum(1 for r in labeled if r.get("gold_label") == "false")
        n = tp + fp
        precision = tp / n if n > 0 else None
        ci_lo, ci_hi = wilson_ci(tp, n) if n > 0 else (None, None)
        results[key] = {
            "total_candidates": len(class_rows),
            "labeled": n,
            "tp": tp,
            "fp": fp,
            "precision": precision,
            "ci_lo": ci_lo,
            "ci_hi": ci_hi,
        }
    return results


def compute_recall_by_class(slices: list[dict]) -> dict:
    results = {}
    reviewed = [s for s in slices if s.get("annotation_status") == "done"]
    n_reviewed = len(reviewed)

    for key, _ in ARTIFACT_CLASSES:
        miss_col = MISS_COLUMNS[key]
        missed_count = 0
        slices_with_miss = 0
        for s in reviewed:
            val = s.get(miss_col, "").strip()
            if val:
                items = [x.strip() for x in val.split(";") if x.strip()]
                if items:
                    missed_count += len(items)
                    slices_with_miss += 1

        results[key] = {
            "reviewed_slices": n_reviewed,
            "slices_with_miss": slices_with_miss,
            "missed_artifact_count": missed_count,
            "miss_rate": slices_with_miss / n_reviewed if n_reviewed > 0 else None,
        }
    return results


def generate_latex_table(prec: dict, recall: dict) -> str:
    total_candidates = sum(prec[k]["total_candidates"] for k, _ in ARTIFACT_CLASSES)
    reviewed_slices = recall[ARTIFACT_CLASSES[0][0]]["reviewed_slices"]
    lines = [
        r"\begin{table*}[t]",
        r"\centering",
        (
            r"\caption{Tier~C validation summary with per-class precision (95\% Wilson CI) and file-slice miss rates "
            f"($n={total_candidates}$ candidates, $n={reviewed_slices}$ reviewed slices). "
            r"Adjudication is automated: model and dataset IDs are resolved against the Hugging Face API; runtime, "
            r"service, workflow, and evaluation candidates are validated by deterministic pattern checks.}"
        ),
        r"\label{tab:validation-tier-c}",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{3.6pt}",
        r"\resizebox{\textwidth}{!}{%",
        r"\begin{tabular}{lrrrrrrr}",
        r"\toprule",
        r"Artifact class & Candidates & Labeled & TP & FP & Precision [95\% CI]$\uparrow$ & Reviewed slices & Slices w/ miss$\downarrow$ \\",
        r"\midrule",
    ]

    total_candidates = 0
    total_labeled = 0
    total_tp = 0
    total_fp = 0

    for key, label in ARTIFACT_CLASSES:
        p = prec[key]
        r = recall[key]
        total_candidates += p["total_candidates"]
        total_labeled += p["labeled"]
        total_tp += p["tp"]
        total_fp += p["fp"]

        if p["precision"] is not None:
            prec_str = f"{p['precision']:.3f} [{p['ci_lo']:.2f}, {p['ci_hi']:.2f}]"
        else:
            prec_str = "---"

        lines.append(
            f"{label} & {p['total_candidates']} & {p['labeled']} & {p['tp']} & {p['fp']} "
            f"& {prec_str} & {r['reviewed_slices']} & {r['slices_with_miss']} \\\\"
        )

    # Summary row
    overall_n = total_tp + total_fp
    if overall_n > 0:
        overall_prec = total_tp / overall_n
        ci_lo, ci_hi = wilson_ci(total_tp, overall_n)
        overall_str = f"{overall_prec:.3f} [{ci_lo:.2f}, {ci_hi:.2f}]"
    else:
        overall_str = "---"

    total_reviewed = recall[ARTIFACT_CLASSES[0][0]]["reviewed_slices"]
    total_slices_miss = sum(recall[k]["slices_with_miss"] for k, _ in ARTIFACT_CLASSES)

    lines.extend([
        r"\midrule",
        f"\\textbf{{Overall}} & {total_candidates} & {total_labeled} & {total_tp} & {total_fp} "
        f"& {overall_str} & {total_reviewed} & {total_slices_miss} \\\\",
        r"\bottomrule",
        r"\end{tabular}%",
        r"}",
        r"\end{table*}",
    ])
    return "\n".join(lines) + "\n"


def main() -> None:
    candidates = load_positive_candidates()
    slices = load_file_slices()

    prec = compute_precision_by_class(candidates)
    recall = compute_recall_by_class(slices)

    # Print summary
    print("=== Per-Class Precision (95% Wilson CI) ===")
    for key, label in ARTIFACT_CLASSES:
        p = prec[key]
        if p["precision"] is not None:
            print(f"  {label:20s}: {p['precision']:.3f} [{p['ci_lo']:.3f}, {p['ci_hi']:.3f}]  (n={p['labeled']})")
        else:
            print(f"  {label:20s}: --- (n=0)")

    print("\n=== Per-Class File-Slice Miss Rate ===")
    for key, label in ARTIFACT_CLASSES:
        r = recall[key]
        print(f"  {label:20s}: {r['slices_with_miss']}/{r['reviewed_slices']} slices, {r['missed_artifact_count']} artifacts missed")

    # Generate LaTeX table
    TABLE_DIR.mkdir(parents=True, exist_ok=True)
    latex = generate_latex_table(prec, recall)
    (TABLE_DIR / "validation_tier_c_table.tex").write_text(latex, encoding="utf-8")
    print(f"\nLaTeX table written to {TABLE_DIR / 'validation_tier_c_table.tex'}")

    # Save v2 summary
    summary = {
        "precision_by_class": prec,
        "recall_by_class": recall,
        "overall": {
            "total_candidates": sum(prec[k]["total_candidates"] for k, _ in ARTIFACT_CLASSES),
            "total_labeled": sum(prec[k]["labeled"] for k, _ in ARTIFACT_CLASSES),
            "total_tp": sum(prec[k]["tp"] for k, _ in ARTIFACT_CLASSES),
            "total_fp": sum(prec[k]["fp"] for k, _ in ARTIFACT_CLASSES),
        },
    }
    (VALIDATION_DIR / "annotation_summary_v2.json").write_text(
        json.dumps(summary, indent=2, default=str) + "\n", encoding="utf-8"
    )
    print(f"Summary written to {VALIDATION_DIR / 'annotation_summary_v2.json'}")


if __name__ == "__main__":
    main()
