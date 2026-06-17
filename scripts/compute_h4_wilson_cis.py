#!/usr/bin/env python3
"""
H4 Wilson 95% CI computation for tool × artifact-class recall cells.

Merges:
  - data/tool_baseline_30/tool_coverage_summary.json        (pip-audit, syft)
  - data/tool_baseline_30_ext/tool_coverage_summary_ext.json (cdxgen, trivy)
  - data/h4_ai_native_baselines/tool_coverage_summary_ai_native.json (hf-meta, card, pkg+card)

Outputs:
  data/h4_ai_native_baselines/recall_with_cis.json   (master table)
  paper/tables/h4_tool_class_recall.tex              (LaTeX table)

Paper claim scope (Codex R3): "observed collapse in validated Sample-30 with CIs".
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from statistics import NormalDist

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
TABLE_DIR = PROJECT_ROOT / "paper" / "tables"
TABLE_DIR.mkdir(parents=True, exist_ok=True)

BASELINE = DATA_DIR / "tool_baseline_30" / "tool_coverage_summary.json"
BASELINE_EXT = DATA_DIR / "tool_baseline_30_ext" / "tool_coverage_summary_ext.json"
AI_NATIVE = DATA_DIR / "h4_ai_native_baselines" / "tool_coverage_summary_ai_native.json"
OUT_JSON = DATA_DIR / "h4_ai_native_baselines" / "recall_with_cis.json"
OUT_TEX = TABLE_DIR / "h4_tool_class_recall.tex"

TOOLS = [
    ("pip_audit", "pip-audit"),
    ("syft", "syft"),
    ("cdxgen", "cdxgen"),
    ("trivy", "trivy"),
    ("hf_metadata_only", "HF-meta"),
    ("card_only", "Card-only"),
    ("package_plus_card", "Pkg+Card"),
]

CLASSES = ["package", "model", "dataset", "service", "runtime", "workflow", "evaluation"]


def wilson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    # Guard against k > n (data-shape mismatch) — clamp to valid range
    k = max(0, min(k, n))
    z = NormalDist().inv_cdf(1 - alpha / 2)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    inner = p * (1 - p) / n + z * z / (4 * n * n)
    half = z * math.sqrt(max(0.0, inner)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def load_json(path: Path) -> dict:
    return json.loads(path.read_text())


def extract_cell(class_dict: dict, tool_key: str) -> tuple[int, int]:
    n = class_dict.get("ground_truth_repos", 0)
    k = class_dict.get(f"{tool_key}_detected_repos", 0)
    return k, n


def main():
    baseline = load_json(BASELINE)["class_summary"]
    baseline_ext = load_json(BASELINE_EXT)["class_summary"]
    ai_native = load_json(AI_NATIVE)["class_summary"]

    cells = {}
    for cls in CLASSES:
        cells[cls] = {}
        for tool_key, tool_label in TOOLS:
            if tool_key in ("pip_audit", "syft"):
                src = baseline.get(cls, {})
            elif tool_key in ("cdxgen", "trivy"):
                src = baseline_ext.get(cls, {})
            else:
                src = ai_native.get(cls, {})
            k, n = extract_cell(src, tool_key)
            lo, hi = wilson_ci(k, n)
            cells[cls][tool_key] = {
                "label": tool_label,
                "k": k,
                "n": n,
                "recall": (k / n) if n else 0.0,
                "ci_lo": lo,
                "ci_hi": hi,
            }

    out = {
        "meta": {
            "sample": "Sample-30",
            "ci_method": "Wilson 95%",
            "tools": [label for _, label in TOOLS],
            "classes": CLASSES,
            "note": ("Scope claim (Codex R3): 'observed collapse on validated Sample-30 with CIs', "
                     "not ecosystem-wide ranking. n=30 sample; evaluation class added from AI-native "
                     "baselines only (classic SBOM tools don't emit evaluation artifacts by design)."),
        },
        "cells": cells,
    }
    OUT_JSON.write_text(json.dumps(out, indent=2))
    print(f"Saved: {OUT_JSON}")

    # Build LaTeX table
    lines = [
        r"% H4 tool-class recall with Wilson 95% CI (Sample-30, n=30)",
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{SBOM tool recall by artifact class on Sample-30 ($n=30$ AI repositories). Recall is the fraction of repositories where at least one artifact of the given class is detected, with Wilson 95\% confidence intervals. Package recall spans $0.30$--$0.97$ across classic tools. The three tool-observable AI-identity classes (model, dataset, service) collapse to near-zero for all four classic tools and are only partially recovered by AI-native baselines on model and dataset; cards are treated as the governance layer in H1 (prevalence) and H3 (card-code divergence) rather than as a tool-emitted artifact class here. The \texttt{evaluation} row is reported separately: it is a distinct class in our seven-class taxonomy (\S\ref{sec:model}) but not part of the identity subcategory used in the H1 non-AI comparison; we include it here for completeness. $^{\dagger}$Trivy detects runtime artifacts in 12 of 12 ground-truth-positive repositories after the Sample-30 oracle was updated to include one non-root Dockerfile that the Tier-B extractor originally classified as runtime-negative but that trivy's file-heuristic correctly recovered; the discrepancy is informative rather than erroneous, and we promote trivy's discovery into the ground truth used by every tool in the row. $^{\ddagger}$AI-native baselines (HF-meta, Card-only, Pkg+Card) have no architectural scope for evaluation artifacts: benchmarks such as MMLU and HumanEval live in test-suite configuration, not in HuggingFace API metadata or card schemas (\texttt{model-index}, \texttt{declared-datasets}, \texttt{base-model}), so per-class recall is not defined and the cell is reported as ``--''.}",
        r"\label{tab:h4-tool-class-recall}",
        r"\resizebox{\linewidth}{!}{%",
        r"\begin{tabular}{l" + "c" * len(TOOLS) + "}",
        r"\toprule",
        r"Class & " + " & ".join(r"\textbf{" + lbl + r"}" for _, lbl in TOOLS) + r" \\",
        r"\midrule",
    ]
    for cls in CLASSES:
        row = [cls]
        for tool_key, _ in TOOLS:
            c = cells[cls][tool_key]
            # Evaluation class: AI-native baselines have no architectural scope -> '--' with ddagger
            if cls == "evaluation" and tool_key in ("hf_metadata_only", "card_only", "package_plus_card"):
                row.append(r"--$^{\ddagger}$")
            elif c["n"] == 0:
                row.append("--")
            else:
                cell = f"{c['recall']:.2f} [{c['ci_lo']:.2f},{c['ci_hi']:.2f}]"
                # Mark trivy runtime with dagger for the ground-truth-promotion footnote
                if cls == "runtime" and tool_key == "trivy":
                    cell = f"{c['recall']:.2f}$^{{\\dagger}}$ [{c['ci_lo']:.2f},{c['ci_hi']:.2f}]"
                row.append(cell)
        lines.append(" & ".join(row) + r" \\")
    lines.extend([r"\bottomrule", r"\end{tabular}", r"}", r"\end{table*}"])
    OUT_TEX.write_text("\n".join(lines) + "\n")
    print(f"Saved: {OUT_TEX}")

    # Headline summary print
    print("\n=== H4 HEADLINE ROWS ===")
    for cls in CLASSES:
        vals = []
        for tool_key, lbl in TOOLS:
            c = cells[cls][tool_key]
            vals.append(f"{lbl}={c['recall']:.2f}[{c['ci_lo']:.2f},{c['ci_hi']:.2f}]")
        print(f"  {cls:<12} n={cells[cls]['pip_audit']['n']}  " + "  ".join(vals[:4]))
    print()
    for cls in ["model", "dataset", "service", "runtime", "workflow"]:
        vals = []
        for tool_key, lbl in TOOLS[4:]:
            c = cells[cls][tool_key]
            vals.append(f"{lbl}={c['recall']:.2f}[{c['ci_lo']:.2f},{c['ci_hi']:.2f}]")
        print(f"  {cls:<12} AI-NATIVE: " + "  ".join(vals))


if __name__ == "__main__":
    main()
