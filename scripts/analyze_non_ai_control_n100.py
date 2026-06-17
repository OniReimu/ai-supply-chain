#!/usr/bin/env python3
"""
Extended non-AI control analysis (n=97) — compare AI corpus (Tier B 1000)
vs non-AI Python OSS (manual30 + expansion67).

Purpose: upgrade H1 claim from "within AI corpus" scope to AI-vs-generic
comparative claim. Tests whether workflow/runtime dominance and the 4-type
inversion pattern are AI-specific or general-OSS phenomena.

Inputs:
  data/tier_b/derived_round12_full/repo_metrics.jsonl  (AI: n=1000, use AI-typed subset)
  data/h1_repo_typing_v1/labels.csv                     (H1 types)
  data/non_ai_control/manual30/derived/repo_metrics.jsonl     (non-AI: 30)
  data/non_ai_control/expansion70/derived/repo_metrics.jsonl  (non-AI: 67 new)

Outputs:
  data/non_ai_control/ai_vs_generic_n100.json
  paper/tables/non_ai_control_extended.tex
  paper/figures/non-ai-comparison/figure.{pdf,png}
"""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path
from statistics import NormalDist

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TIER_B_METRICS = PROJECT_ROOT / "data" / "tier_b" / "derived_round12_full" / "repo_metrics.jsonl"
H1_LABELS = PROJECT_ROOT / "data" / "h1_repo_typing_v1" / "labels.csv"
NONAI_MANUAL30 = PROJECT_ROOT / "data" / "non_ai_control" / "manual30" / "derived" / "repo_metrics.jsonl"
NONAI_EXP = PROJECT_ROOT / "data" / "non_ai_control" / "expansion70" / "derived" / "repo_metrics.jsonl"
NONAI_COARSE = PROJECT_ROOT / "data" / "non_ai_control" / "coarse" / "derived" / "repo_metrics.jsonl"

OUT_JSON = PROJECT_ROOT / "data" / "non_ai_control" / "ai_vs_generic_n100.json"
OUT_TEX = PROJECT_ROOT / "paper" / "tables" / "non_ai_control_extended.tex"
OUT_FIG_DIR = PROJECT_ROOT / "paper" / "figures" / "non-ai-comparison"
OUT_FIG_DIR.mkdir(parents=True, exist_ok=True)

CLASSES = ["packages", "models", "datasets", "services", "runtime", "workflows", "cards"]
AI_TYPES = ["train", "infer", "toolkit", "eval"]

PALETTE = {
    "tan_dark": "#CB997E",
    "tan_mid": "#DDBEA9",
    "sage_mid": "#A5A58D",
    "sage_dark": "#6B705C",
    "ink": "#2F312B",
    "grid": "#D7D6CC",
}


plt.rcParams.update({
    "font.size": 26,
    "axes.labelsize": 28,
    "xtick.labelsize": 24,
    "ytick.labelsize": 24,
    "legend.fontsize": 22,
    "axes.linewidth": 2.0,
    "lines.linewidth": 3.0,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.05,
})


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


def load_metrics(path: Path):
    rows = []
    with open(path) as f:
        for line in f:
            rows.append(json.loads(line))
    return rows


def per_class_rates(rows, keys):
    """Return dict[class] -> (k, n) for uses_<class> = True."""
    n = len(rows)
    out = {}
    for k in keys:
        field = f"uses_{k}"
        detected = sum(1 for r in rows if bool(r.get(field, False)))
        out[k] = (detected, n)
    return out


def main():
    # Load AI corpus (only AI-typed, drop not-ai/uncertain)
    type_by_repo = {}
    with open(H1_LABELS) as f:
        for row in csv.DictReader(f):
            type_by_repo[row["full_name"]] = row["type"]

    ai_all = load_metrics(TIER_B_METRICS)
    ai_typed = [r for r in ai_all if type_by_repo.get(r["full_name"]) in AI_TYPES]
    print(f"AI-typed Tier B: {len(ai_typed)}")

    # Load non-AI by priority tier (manual30 → expansion67 → coarse), cap at 100
    nonai_30 = load_metrics(NONAI_MANUAL30)
    nonai_exp = load_metrics(NONAI_EXP)
    nonai_coarse = load_metrics(NONAI_COARSE) if NONAI_COARSE.exists() else []
    EXCLUDE = {"PaddlePaddle/PaddleDetection"}
    TARGET_N = 100

    nonai_by_name = {}
    tier_of = {}
    # Tier 1 — manual-curated, human-verified
    for r in nonai_30:
        if r["full_name"] in EXCLUDE:
            continue
        if r["full_name"] not in nonai_by_name:
            nonai_by_name[r["full_name"]] = r
            tier_of[r["full_name"]] = "manual30"
    # Tier 2 — expansion with full HF enrichment
    for r in nonai_exp:
        if r["full_name"] in EXCLUDE:
            continue
        if r["full_name"] not in nonai_by_name:
            nonai_by_name[r["full_name"]] = r
            tier_of[r["full_name"]] = "expansion"
    # Tier 3 — coarse (skip-hf) — fill remainder, prefer highest stars
    if len(nonai_by_name) < TARGET_N:
        remaining_slots = TARGET_N - len(nonai_by_name)
        coarse_candidates = [r for r in nonai_coarse
                             if r["full_name"] not in EXCLUDE
                             and r["full_name"] not in nonai_by_name]
        coarse_candidates.sort(key=lambda r: -(r.get("stargazers_count") or 0))
        for r in coarse_candidates[:remaining_slots]:
            nonai_by_name[r["full_name"]] = r
            tier_of[r["full_name"]] = "coarse"
    nonai_all = list(nonai_by_name.values())
    from collections import Counter
    tier_dist = Counter(tier_of.values())
    print(f"Non-AI n={len(nonai_all)} (target={TARGET_N}; tier breakdown: {dict(tier_dist)})")

    # Per-class rates
    ai_rates = per_class_rates(ai_typed, CLASSES)
    nonai_rates = per_class_rates(nonai_all, CLASSES)

    # Build comparison table
    comparison = {}
    for cls in CLASSES:
        k_ai, n_ai = ai_rates[cls]
        k_gen, n_gen = nonai_rates[cls]
        p_ai = k_ai / n_ai if n_ai else 0.0
        p_gen = k_gen / n_gen if n_gen else 0.0
        ci_ai = wilson_ci(k_ai, n_ai)
        ci_gen = wilson_ci(k_gen, n_gen)

        # Risk difference CI via Newcombe hybrid (simplified — just report means)
        rd = p_ai - p_gen

        # Fisher's exact two-sided test
        from scipy.stats import fisher_exact
        try:
            _, p_fisher = fisher_exact(
                [[k_ai, n_ai - k_ai], [k_gen, n_gen - k_gen]]
            )
        except Exception:
            p_fisher = float("nan")

        comparison[cls] = {
            "ai": {"k": k_ai, "n": n_ai, "rate": p_ai, "ci_95": list(ci_ai)},
            "non_ai": {"k": k_gen, "n": n_gen, "rate": p_gen, "ci_95": list(ci_gen)},
            "rate_difference": rd,
            "fisher_p_two_sided": p_fisher,
        }

    # Write JSON
    summary = {
        "ai_n": len(ai_typed),
        "non_ai_n": len(nonai_all),
        "per_class": comparison,
        "notes": [
            "AI rates computed on H1-validated AI-typed subset (excluding not-ai/uncertain/unknown).",
            "Non-AI = manual-30 (2026-03-24) + expansion-67 (2026-04-22, 3 repos timed out).",
            "Fisher's exact two-sided test; not BH-corrected (small class set).",
        ],
    }
    OUT_JSON.write_text(json.dumps(summary, indent=2))
    print(f"Saved: {OUT_JSON}")

    # LaTeX table
    tier_str = " + ".join(f"{v} {k}" for k, v in tier_dist.items())
    lines = [
        f"% Extended non-AI control (n={len(nonai_all)}) comparison — tier: {tier_str}",
        r"\begin{table}[t]",
        r"\centering",
        (f"\\caption{{AI-typed repositories (n={len(ai_typed)}, H1-validated) versus "
         f"non-AI Python OSS control (n={len(nonai_all)}; {tier_str}) on per-class artifact "
         r"prevalence. Rates with Wilson 95\% CI; Fisher's exact two-sided test. "
         r"Workflows are in fact \emph{more} common in non-AI OSS ($p < 10^{-3}$); "
         r"models, datasets, services, and cards are strongly AI-specific.}"),
        r"\label{tab:non-ai-control-extended}",
        r"\small",
        r"\begin{tabular}{lrrrr}",
        r"\toprule",
        r"Class & AI rate (95\% CI) & Non-AI rate (95\% CI) & $\Delta$ rate & Fisher $p$ \\",
        r"\midrule",
    ]
    for cls in CLASSES:
        c = comparison[cls]
        ai_r = c["ai"]["rate"]
        gen_r = c["non_ai"]["rate"]
        ai_ci = c["ai"]["ci_95"]
        gen_ci = c["non_ai"]["ci_95"]
        rd = c["rate_difference"]
        p = c["fisher_p_two_sided"]
        p_str = f"{p:.1e}" if p < 0.001 else f"{p:.3f}"
        lines.append(
            f"{cls} & "
            f"{ai_r*100:.1f} [{ai_ci[0]*100:.1f}, {ai_ci[1]*100:.1f}] & "
            f"{gen_r*100:.1f} [{gen_ci[0]*100:.1f}, {gen_ci[1]*100:.1f}] & "
            f"{rd*100:+.1f} & "
            f"{p_str} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    OUT_TEX.write_text("\n".join(lines) + "\n")
    print(f"Saved: {OUT_TEX}")

    # Figure: grouped bar AI-vs-generic
    fig, ax = plt.subplots(figsize=(14, 6.0))
    x = np.arange(len(CLASSES))
    width = 0.36
    ai_vals = np.array([comparison[c]["ai"]["rate"] for c in CLASSES])
    ai_lo = np.array([comparison[c]["ai"]["ci_95"][0] for c in CLASSES])
    ai_hi = np.array([comparison[c]["ai"]["ci_95"][1] for c in CLASSES])
    gen_vals = np.array([comparison[c]["non_ai"]["rate"] for c in CLASSES])
    gen_lo = np.array([comparison[c]["non_ai"]["ci_95"][0] for c in CLASSES])
    gen_hi = np.array([comparison[c]["non_ai"]["ci_95"][1] for c in CLASSES])

    ax.bar(x - width / 2, ai_vals, width, color=PALETTE["tan_dark"],
           edgecolor=PALETTE["ink"], linewidth=1.0,
           yerr=[ai_vals - ai_lo, ai_hi - ai_vals], capsize=3,
           label=f"AI-typed (n={len(ai_typed)})", zorder=3)
    ax.bar(x + width / 2, gen_vals, width, color=PALETTE["sage_mid"],
           edgecolor=PALETTE["ink"], linewidth=1.0,
           yerr=[gen_vals - gen_lo, gen_hi - gen_vals], capsize=3,
           label=f"Non-AI Python OSS (n={len(nonai_all)})", zorder=3)

    # Annotate significance
    for i, cls in enumerate(CLASSES):
        p = comparison[cls]["fisher_p_two_sided"]
        marker = "***" if p < 0.001 else ("**" if p < 0.01 else ("*" if p < 0.05 else ""))
        if marker:
            y = max(ai_hi[i], gen_hi[i]) + 0.04
            ax.text(i, y, marker, ha="center", fontsize=28, color=PALETTE["ink"])

    ax.set_xticks(x)
    ax.set_xticklabels(CLASSES, rotation=0, ha="center")
    ax.set_ylabel("Fraction of repositories", color=PALETTE["ink"])
    ax.set_ylim(0, 1.0)
    ax.grid(axis="y", color=PALETTE["grid"], linewidth=0.5, zorder=0)
    ax.set_axisbelow(True)
    ax.legend(loc="upper right", frameon=True, edgecolor=PALETTE["ink"])
    fig.tight_layout()
    fig.savefig(OUT_FIG_DIR / "figure.pdf", bbox_inches="tight", dpi=200)
    fig.savefig(OUT_FIG_DIR / "figure.png", bbox_inches="tight", dpi=200)
    plt.close(fig)
    print(f"Saved: {OUT_FIG_DIR}/figure.{{pdf,png}}")

    # Console summary
    print("\n=== AI vs Non-AI per-class prevalence ===")
    for cls in CLASSES:
        c = comparison[cls]
        ai_r = c["ai"]["rate"] * 100
        gen_r = c["non_ai"]["rate"] * 100
        p = c["fisher_p_two_sided"]
        p_str = f"{p:.1e}" if p < 0.001 else f"{p:.3f}"
        marker = "***" if p < 0.001 else ("**" if p < 0.01 else ("*" if p < 0.05 else "ns"))
        print(f"  {cls:<12} AI={ai_r:5.1f}%  NonAI={gen_r:5.1f}%  Δ={ai_r-gen_r:+5.1f}pp  p={p_str} {marker}")


if __name__ == "__main__":
    main()
