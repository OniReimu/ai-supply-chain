"""Analyze H4 typed-100 SBOM tool detection vs ground truth.
Computes per-class detected/ground-truth/recall + Wilson 95% CIs for each
of 4 SBOM tools (pip-audit, syft, cdxgen, trivy). Compares to Sample-30
numbers and reports the AI-identity collapse claim at n=100.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"
OUT_DIR = DATA_DIR / "tool_baseline_typed100"

GT_PATH = OUT_DIR / "ground_truth.jsonl"
DETECTION_PATH = OUT_DIR / "detection_summary.json"
SAMPLE30_PATH = DATA_DIR / "tool_baseline_30" / "tool_coverage_summary.json"
SAMPLE30_EXT_PATH = DATA_DIR / "tool_baseline_30_ext" / "tool_coverage_summary_ext.json"

OUT_RECALL_JSON = OUT_DIR / "recall_with_cis.json"

ARTIFACT_CLASSES = ["package", "model", "dataset", "service", "runtime", "workflow", "evaluation"]
TOOLS = ["pip_audit", "syft", "cdxgen", "trivy"]


def wilson_ci(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    """Two-sided 95% Wilson score interval."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def main() -> None:
    gt: dict[str, dict] = {}
    with GT_PATH.open() as fh:
        for line in fh:
            d = json.loads(line)
            gt[d["full_name"]] = d["ground_truth"]

    detection = json.loads(DETECTION_PATH.read_text(encoding="utf-8"))
    per_repo = {r["full_name"]: r for r in detection["per_repo"]}

    n = len(per_repo)
    by_class: dict[str, dict] = {}
    for klass in ARTIFACT_CLASSES:
        gt_count = sum(1 for fn in per_repo if gt[fn][klass])
        cell = {"ground_truth_repos": gt_count}
        for tool in TOOLS:
            tool_key = f"{tool}_detected"
            tp = sum(1 for fn, row in per_repo.items() if gt[fn][klass] and row[tool_key][klass])
            fp = sum(1 for fn, row in per_repo.items() if not gt[fn][klass] and row[tool_key][klass])
            det = sum(1 for fn, row in per_repo.items() if row[tool_key][klass])
            recall = (tp / gt_count) if gt_count > 0 else 0.0
            wlow, whigh = wilson_ci(tp, gt_count) if gt_count > 0 else (0.0, 0.0)
            # Repo-level "tool detected ANY artifact in this class" UB
            zeros_lo, zeros_hi = wilson_ci(det, n)
            cell[tool] = {
                "detected_repos": det,
                "tp": tp,
                "fp": fp,
                "recall": recall,
                "wilson_lo": wlow,
                "wilson_hi": whigh,
                "any_detection_rate_wilson_lo": zeros_lo,
                "any_detection_rate_wilson_hi": zeros_hi,
            }
        by_class[klass] = cell

    # AI-identity collapse summary
    ai_classes = ["model", "dataset", "service"]
    ai_summary = {}
    for tool in TOOLS:
        zeros_n100 = sum(by_class[k][tool]["detected_repos"] for k in ai_classes)
        gt_n100 = sum(by_class[k]["ground_truth_repos"] for k in ai_classes)
        ai_summary[tool] = {
            "ai_identity_total_detections": zeros_n100,
            "ai_identity_total_ground_truth": gt_n100,
            "collapse_confirmed": zeros_n100 == 0,
        }

    # Compare to Sample-30
    s30 = json.loads(SAMPLE30_PATH.read_text())
    s30_ext = json.loads(SAMPLE30_EXT_PATH.read_text()) if SAMPLE30_EXT_PATH.exists() else None

    out = {
        "n": n,
        "by_class": by_class,
        "ai_identity_collapse_summary": ai_summary,
        "sample30_reference": {
            "n": 30,
            "by_class": s30.get("class_summary", {}),
        },
    }
    if s30_ext:
        out["sample30_ext_reference"] = {"by_class": s30_ext.get("class_summary", {})}

    OUT_RECALL_JSON.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_RECALL_JSON}\n")

    print("=" * 72)
    print(f"H4 typed-100 (n={n}) per-class recall + 95% Wilson CIs")
    print("=" * 72)
    print(f"{'class':<12} {'gt':>4} | " + " | ".join(f"{t:>10}" for t in TOOLS))
    for klass in ARTIFACT_CLASSES:
        cell = by_class[klass]
        gt_n = cell["ground_truth_repos"]
        cells = []
        for tool in TOOLS:
            t = cell[tool]
            cells.append(f"{t['recall']:.2f}[{t['wilson_lo']:.2f},{t['wilson_hi']:.2f}]")
        print(f"{klass:<12} {gt_n:>4} | " + " | ".join(c.rjust(10) for c in cells))

    print("\nAI-identity collapse (model+dataset+service) at n=100:")
    for tool, s in ai_summary.items():
        n_total = s["ai_identity_total_ground_truth"]
        z_lo, z_hi = wilson_ci(s["ai_identity_total_detections"], n_total) if n_total else (0, 0)
        print(f"  {tool}: {s['ai_identity_total_detections']}/{n_total} detected → 95% Wilson UB on recall = {z_hi:.3f}")


if __name__ == "__main__":
    main()
