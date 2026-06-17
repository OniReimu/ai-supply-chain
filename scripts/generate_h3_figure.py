#!/usr/bin/env python3
"""
Generate H3 card-code divergence figures for the paper.

Produces two figures per protocol §6.2:
  (a) paper/figures/h3-card-code-divergence/venn_per_type.{pdf,png}
      — 4-panel small-multiples Venn diagrams (card-only / both / code-only)
        stratified by repo type (train / infer / toolkit / eval)
  (b) paper/figures/h3-card-code-divergence/divergence_bar.{pdf,png}
      — Grouped bar chart of exact / missing / ambiguous per repo type
        with Wilson 95% CIs on divergence rate

Style: paper's standard earth-tone palette (consistent with H1 and H4).

Inputs:
  data/h3_card_code_divergence/full/labels_final.csv
  data/h3_card_code_divergence/full/pairs.jsonl
  data/h3_card_code_divergence/full/sample_91.csv
"""

from __future__ import annotations

import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, Rectangle
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
H3_DIR = PROJECT_ROOT / "data" / "h3_card_code_divergence" / "full"
FIG_DIR = PROJECT_ROOT / "paper" / "figures" / "h3-card-code-divergence"
FIG_DIR.mkdir(parents=True, exist_ok=True)

# Consistent with generate_h1_exec_context_figure.py palette
PALETTE = {
    "tan_dark": "#CB997E",
    "tan_mid": "#DDBEA9",
    "cream": "#FDE8D5",
    "sage_light": "#B8B7A3",
    "sage_mid": "#A5A58D",
    "sage_dark": "#6B705C",
    "ink": "#2F312B",
    "grid": "#D7D6CC",
}

TYPES = ["train", "infer", "toolkit", "eval"]
TYPE_LABELS = {
    "train": "Training",
    "infer": "Inference",
    "toolkit": "Toolkit",
    "eval": "Evaluation",
}

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 26,
    "axes.labelsize": 28,
    "axes.titlesize": 28,
    "legend.fontsize": 22,
    "xtick.labelsize": 24,
    "ytick.labelsize": 24,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "axes.edgecolor": PALETTE["ink"],
    "axes.linewidth": 2.0,
    "lines.linewidth": 3.0,
    "axes.grid": False,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.05,
})


def wilson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Wilson score CI for binomial proportion."""
    if n == 0:
        return (0.0, 0.0)
    from statistics import NormalDist
    z = NormalDist().inv_cdf(1 - alpha / 2)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def load_data():
    type_by_repo = {}
    with open(H3_DIR / "sample_91.csv") as f:
        for row in csv.DictReader(f):
            type_by_repo[row["full_name"]] = row["type"]

    labels = []
    with open(H3_DIR / "labels_final.csv") as f:
        for row in csv.DictReader(f):
            row["repo_type"] = type_by_repo.get(row["repo_full_name"], "unknown")
            labels.append(row)
    return labels


def compute_per_type(labels):
    """Return per-type counts of card-only, both, code-only, plus label histogram."""
    per_type = {}
    for t in TYPES:
        sub = [r for r in labels if r["repo_type"] == t]
        n = len(sub)
        # Card-only and code-only from label semantics
        both = sum(1 for r in sub if r["label"] == "exact" or r["label"] == "alias")
        card_only = sum(1 for r in sub if r["label"] == "missing"
                        and r["sub_label"] in ("card_only", "card_only_orphan", "card_only_with_mirrors"))
        code_only = sum(1 for r in sub if r["label"] == "missing"
                        and r["sub_label"] in ("code_only", "code_only_orphan", "code_only_with_mirrors", "config_driven"))
        # Label distribution
        label_counts = Counter(r["label"] for r in sub)
        divergent = label_counts.get("missing", 0) + label_counts.get("ambiguous", 0)
        div_ci = wilson_ci(divergent, n)
        per_type[t] = {
            "n": n,
            "both": both,
            "card_only": card_only,
            "code_only": code_only,
            "exact": label_counts.get("exact", 0),
            "alias": label_counts.get("alias", 0),
            "missing": label_counts.get("missing", 0),
            "ambiguous": label_counts.get("ambiguous", 0),
            "divergent": divergent,
            "divergence_rate": divergent / n if n else 0.0,
            "divergence_ci_lo": div_ci[0],
            "divergence_ci_hi": div_ci[1],
            "agreement_rate": (label_counts.get("exact", 0) + label_counts.get("alias", 0)) / n if n else 0.0,
        }
    return per_type


def draw_venn(ax, card_only, both, code_only, title_text, type_label):
    """Draw a 2-circle Venn diagram with earth-tone fills."""
    ax.set_xlim(-2.8, 2.8)
    ax.set_ylim(-2.0, 2.2)
    ax.set_aspect("equal")
    ax.axis("off")

    # Circle positions
    cx_card, cy = -0.9, 0.0
    cx_code, _ = 0.9, 0.0
    r = 1.4

    # Card-side (left) and code-side (right)
    c1 = Circle((cx_card, cy), r, facecolor=PALETTE["tan_mid"], edgecolor=PALETTE["ink"],
                linewidth=1.4, alpha=0.75, zorder=2)
    c2 = Circle((cx_code, cy), r, facecolor=PALETTE["sage_mid"], edgecolor=PALETTE["ink"],
                linewidth=1.4, alpha=0.75, zorder=2)
    ax.add_patch(c1)
    ax.add_patch(c2)

    # Labels
    ax.text(cx_card - 0.7, cy, f"{card_only}", fontsize=32, ha="center", va="center",
            color=PALETTE["ink"], fontweight="bold", zorder=3)
    ax.text(0.0, cy, f"{both}", fontsize=32, ha="center", va="center",
            color=PALETTE["ink"], fontweight="bold", zorder=3)
    ax.text(cx_code + 0.7, cy, f"{code_only}", fontsize=32, ha="center", va="center",
            color=PALETTE["ink"], fontweight="bold", zorder=3)

    ax.text(cx_card - 0.1, cy + r + 0.15, "Card", fontsize=22, ha="center", va="bottom",
            color=PALETTE["ink"], style="italic")
    ax.text(cx_code + 0.1, cy + r + 0.15, "Code", fontsize=22, ha="center", va="bottom",
            color=PALETTE["ink"], style="italic")

    # Per-type label placed below the venn (not a figure title)
    ax.text(0.0, cy - r - 0.55, f"{type_label} (n={title_text})",
            fontsize=26, ha="center", va="top",
            color=PALETTE["ink"])


def generate_venn_figure(per_type):
    fig, axes = plt.subplots(1, 4, figsize=(18, 5.5))
    for ax, t in zip(axes, TYPES):
        d = per_type[t]
        draw_venn(ax, d["card_only"], d["both"], d["code_only"], d["n"], TYPE_LABELS[t])
    fig.tight_layout()
    out_pdf = FIG_DIR / "venn_per_type.pdf"
    out_png = FIG_DIR / "venn_per_type.png"
    fig.savefig(out_pdf, bbox_inches="tight", dpi=200)
    fig.savefig(out_png, bbox_inches="tight", dpi=200)
    plt.close(fig)
    print(f"Saved: {out_pdf}")
    print(f"Saved: {out_png}")


def generate_bar_figure(per_type):
    fig, ax = plt.subplots(figsize=(12, 6.5))
    x = np.arange(len(TYPES))
    width = 0.22

    exact = np.array([per_type[t]["exact"] / per_type[t]["n"] for t in TYPES])
    missing_co = np.array([per_type[t]["card_only"] / per_type[t]["n"] for t in TYPES])
    missing_coc = np.array([per_type[t]["code_only"] / per_type[t]["n"] for t in TYPES])
    div_rate = np.array([per_type[t]["divergence_rate"] for t in TYPES])
    div_lo = np.array([per_type[t]["divergence_ci_lo"] for t in TYPES])
    div_hi = np.array([per_type[t]["divergence_ci_hi"] for t in TYPES])

    bars_exact = ax.bar(x - width, exact, width, color=PALETTE["sage_dark"],
                        edgecolor=PALETTE["ink"], linewidth=1.0,
                        label="Agreement (exact + alias)", zorder=3)
    bars_card = ax.bar(x, missing_co, width, color=PALETTE["tan_mid"],
                       edgecolor=PALETTE["ink"], linewidth=1.0,
                       label="Card-only (declared but not loaded)", zorder=3)
    bars_code = ax.bar(x + width, missing_coc, width, color=PALETTE["sage_mid"],
                       edgecolor=PALETTE["ink"], linewidth=1.0,
                       label="Code-only (loaded but undeclared)", zorder=3)

    # Divergence rate line with CI
    div_line_x = x + 2.1 * width
    ax.errorbar(div_line_x, div_rate,
                yerr=[div_rate - div_lo, div_hi - div_rate],
                fmt="o", color=PALETTE["tan_dark"], markersize=8,
                capsize=5, capthick=1.4, elinewidth=1.4,
                markeredgecolor=PALETTE["ink"], markeredgewidth=1.2,
                label="Total divergence (Wilson 95% CI)", zorder=4)

    # Percentage labels on bars
    for bars, vals in [(bars_exact, exact), (bars_card, missing_co), (bars_code, missing_coc)]:
        for bar, v in zip(bars, vals):
            if v > 0.02:
                ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.01,
                        f"{v*100:.0f}%", ha="center", va="bottom",
                        fontsize=20, color=PALETTE["ink"])
    # Divergence rate labels
    for xi, rate in zip(div_line_x, div_rate):
        ax.text(xi + 0.04, rate, f"{rate*100:.1f}%", ha="left", va="center",
                fontsize=22, color=PALETTE["tan_dark"], fontweight="bold")

    ax.set_xticks(x + 0.5 * width)
    ax.set_xticklabels([f"{TYPE_LABELS[t]}\n(n={per_type[t]['n']})" for t in TYPES], fontsize=24)
    ax.set_ylabel("Proportion of (repo × artifact) pairs", fontsize=26, color=PALETTE["ink"])
    ax.set_ylim(0, 1.0)
    ax.grid(axis="y", color=PALETTE["grid"], linewidth=0.6, zorder=1)
    ax.set_axisbelow(True)
    ax.legend(loc="upper left", frameon=True, framealpha=0.95,
              edgecolor=PALETTE["ink"], fontsize=22)

    fig.tight_layout()
    out_pdf = FIG_DIR / "divergence_bar.pdf"
    out_png = FIG_DIR / "divergence_bar.png"
    fig.savefig(out_pdf, bbox_inches="tight", dpi=200)
    fig.savefig(out_png, bbox_inches="tight", dpi=200)
    plt.close(fig)
    print(f"Saved: {out_pdf}")
    print(f"Saved: {out_png}")


def write_summary(per_type):
    """Write a JSON summary for the paper + quick sanity checks."""
    out = {
        "per_type": per_type,
        "overall": {
            "n": sum(d["n"] for d in per_type.values()),
            "exact": sum(d["exact"] for d in per_type.values()),
            "alias": sum(d["alias"] for d in per_type.values()),
            "missing": sum(d["missing"] for d in per_type.values()),
            "ambiguous": sum(d["ambiguous"] for d in per_type.values()),
        },
    }
    overall_n = out["overall"]["n"]
    if overall_n:
        div = out["overall"]["missing"] + out["overall"]["ambiguous"]
        out["overall"]["divergence_rate"] = div / overall_n
        out["overall"]["agreement_rate"] = (out["overall"]["exact"] + out["overall"]["alias"]) / overall_n
        ci = wilson_ci(div, overall_n)
        out["overall"]["divergence_ci_95"] = list(ci)
    summary_path = FIG_DIR / "h3_figure_data.json"
    summary_path.write_text(json.dumps(out, indent=2))
    print(f"Saved: {summary_path}")
    return out


def main():
    labels = load_data()
    per_type = compute_per_type(labels)
    summary = write_summary(per_type)
    generate_venn_figure(per_type)
    generate_bar_figure(per_type)

    print("\n=== H3 per-type summary ===")
    for t in TYPES:
        d = per_type[t]
        print(f"{TYPE_LABELS[t]:<11} n={d['n']:<4} "
              f"agreement={d['agreement_rate']*100:.1f}%  "
              f"divergence={d['divergence_rate']*100:.1f}% "
              f"[{d['divergence_ci_lo']*100:.1f}, {d['divergence_ci_hi']*100:.1f}]  "
              f"card-only={d['card_only']}  code-only={d['code_only']}")

    ov = summary["overall"]
    print(f"\nOVERALL n={ov['n']}  agreement={ov['agreement_rate']*100:.1f}%  "
          f"divergence={ov['divergence_rate']*100:.1f}% "
          f"[{ov['divergence_ci_95'][0]*100:.1f}, {ov['divergence_ci_95'][1]*100:.1f}]")


if __name__ == "__main__":
    main()
