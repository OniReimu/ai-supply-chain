#!/usr/bin/env python3
"""
H2 non-plateau figure — 5-point Δ_pkg trajectory with Wilson 95% CI ribbons.

Inputs:
  data/caps_sensitivity/{cap12,cap25,cap50,cap100,nocap}/summary.json

Outputs:
  paper/figures/h2-non-plateau/figure.{pdf,png}
  paper/tables/h2_non_plateau.tex (LaTeX table with per-cap mean + CI + AI-class rates)
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CAPS_DIR = PROJECT_ROOT / "data" / "caps_sensitivity"
FIG_DIR = PROJECT_ROOT / "paper" / "figures" / "h2-non-plateau"
FIG_DIR.mkdir(parents=True, exist_ok=True)
TABLE_DIR = PROJECT_ROOT / "paper" / "tables"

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

MODE_ORDER = ["cap12", "cap25", "cap50", "cap100", "nocap"]
MODE_LABELS = {
    "cap12": "Cap=12/3",
    "cap25": "Cap=25/10",
    "cap50": "Cap=50/50",
    "cap100": "Cap=100/100",
    "nocap": "No cap",
}

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 26,
    "axes.labelsize": 28,
    "axes.titlesize": 28,
    "xtick.labelsize": 24,
    "ytick.labelsize": 24,
    "legend.fontsize": 22,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "axes.edgecolor": PALETTE["ink"],
    "axes.linewidth": 2.0,
    "lines.linewidth": 3.0,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.05,
})


def main():
    # Load all modes that are ready
    summaries = {}
    for mode in MODE_ORDER:
        path = CAPS_DIR / mode / "summary.json"
        if path.exists():
            summaries[mode] = json.loads(path.read_text())

    if len(summaries) < 5:
        missing = set(MODE_ORDER) - set(summaries.keys())
        print(f"WARNING: missing modes: {missing}; will plot partial trajectory")

    modes = [m for m in MODE_ORDER if m in summaries]
    x = np.arange(len(modes))
    delta = np.array([summaries[m]["mean_delta_pkg"] for m in modes])
    delta_lo = np.array([summaries[m]["mean_delta_pkg_ci95"][0] for m in modes])
    delta_hi = np.array([summaries[m]["mean_delta_pkg_ci95"][1] for m in modes])
    model_rate = np.array([summaries[m].get("model_rate", 0) for m in modes])
    dataset_rate = np.array([summaries[m].get("dataset_rate", 0) for m in modes])
    service_rate = np.array([summaries[m].get("service_rate", 0) for m in modes])
    runtime_rate = np.array([summaries[m].get("runtime_rate", 0) for m in modes])
    labels = [MODE_LABELS[m] for m in modes]

    # ========= Panel (a): Δ_pkg trajectory =========
    fig_a, ax_left = plt.subplots(figsize=(9, 6.5))
    ax_left.fill_between(x, delta_lo, delta_hi, color=PALETTE["tan_mid"],
                          alpha=0.4, linewidth=0, label="Bootstrap 95% CI")
    ax_left.plot(x, delta, color=PALETTE["ink"], marker="o", markersize=10,
                 linewidth=2.2, markerfacecolor=PALETTE["tan_dark"],
                 markeredgecolor=PALETTE["ink"], markeredgewidth=1.5,
                 label=r"Mean $\Delta_{\mathrm{pkg}}$", zorder=3)
    for xi, d in zip(x, delta):
        ax_left.text(xi, d + 0.04, f"{d:.2f}", ha="center", va="bottom",
                     fontsize=22, color=PALETTE["ink"], fontweight="bold")

    ax_left.set_xticks(x)
    ax_left.set_xticklabels(labels, rotation=15, ha="right")
    ax_left.set_ylabel(r"Mean $\Delta_{\mathrm{pkg}}$",
                       fontsize=26, color=PALETTE["ink"])
    ax_left.set_ylim(max(0, delta.min() - 0.2), delta.max() + 0.25)
    ax_left.grid(color=PALETTE["grid"], linewidth=0.5, zorder=0)
    ax_left.legend(loc="lower right", frameon=True, edgecolor=PALETTE["ink"])
    ax_left.set_axisbelow(True)

    fig_a.tight_layout()
    for ext, kwargs in (("pdf", {"bbox_inches": "tight"}), ("png", {"bbox_inches": "tight", "dpi": 200})):
        out = FIG_DIR / f"panel_a_delta_trajectory.{ext}"
        fig_a.savefig(out, **kwargs)
        print(f"Saved: {out}")
    plt.close(fig_a)

    # ========= Panel (b): per-class prevalence trajectory =========
    fig_b, ax_right = plt.subplots(figsize=(9, 6.5))
    ax_right.plot(x, model_rate, "o-", color=PALETTE["tan_dark"], markersize=8,
                   linewidth=2.0, label="model", markeredgecolor=PALETTE["ink"], markeredgewidth=1.0)
    ax_right.plot(x, dataset_rate, "s-", color=PALETTE["sage_dark"], markersize=8,
                   linewidth=2.0, label="dataset", markeredgecolor=PALETTE["ink"], markeredgewidth=1.0)
    ax_right.plot(x, service_rate, "^-", color=PALETTE["sage_mid"], markersize=8,
                   linewidth=2.0, label="service", markeredgecolor=PALETTE["ink"], markeredgewidth=1.0)
    ax_right.plot(x, runtime_rate, "D-", color=PALETTE["tan_mid"], markersize=7,
                   linewidth=2.0, label="runtime", markeredgecolor=PALETTE["ink"], markeredgewidth=1.0)

    ax_right.set_xticks(x)
    ax_right.set_xticklabels(labels, rotation=15, ha="right")
    ax_right.set_ylabel("Prevalence",
                        fontsize=26, color=PALETTE["ink"])
    ax_right.set_ylim(0, max(model_rate.max(), dataset_rate.max(),
                              service_rate.max(), runtime_rate.max()) + 0.12)
    ax_right.grid(color=PALETTE["grid"], linewidth=0.5, zorder=0)
    ax_right.legend(loc="upper left", frameon=True, edgecolor=PALETTE["ink"], ncol=2)
    ax_right.set_axisbelow(True)

    fig_b.tight_layout()
    for ext, kwargs in (("pdf", {"bbox_inches": "tight"}), ("png", {"bbox_inches": "tight", "dpi": 200})):
        out = FIG_DIR / f"panel_b_per_class.{ext}"
        fig_b.savefig(out, **kwargs)
        print(f"Saved: {out}")
    plt.close(fig_b)

    # LaTeX table
    lines = [
        r"% H2 non-plateau table: per-cap Δ_pkg with CIs + AI-class rates + runtime (plateau)",
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{Extraction caps sensitivity on a fixed 100-repository Tier-B base set. "
        r"Rows are not strictly paired (per-row $n$ varies $98$--$100$ because two modes had repositories that timed out during the extra-depth scan); the common-completed subset of $97$ repositories shows the same monotone trajectory. Mean $\Delta_{\mathrm{pkg}}$ with bootstrap 95\% CI rises monotonically across all four transitions; AI-identity class discovery (model / dataset / service) does not plateau within tested scan budgets. Runtime prevalence is reported for contrast: it saturates at $47\%$ from the tightest budget (Cap=12/3) and stays within one percentage point at every subsequent budget, including no-cap. Claim is scoped to our extractor pipeline.}",
        r"\label{tab:h2-non-plateau}",
        r"\small",
        r"\begin{tabular}{lrrrrrr|r}",
        r"\toprule",
        r" & & & & \multicolumn{3}{c|}{\textbf{AI-identity classes (non-plateauing)}} & \textbf{Exec-ctx} \\",
        r"Mode & Repos & Mean $\Delta_{\mathrm{pkg}}$ [95\% CI] & $\beta$ rate & "
        r"Model & Dataset & Service & Runtime \\",
        r"\midrule",
    ]
    for m in modes:
        s = summaries[m]
        beta = s.get("beta_rate", 0)
        lines.append(
            f"{MODE_LABELS[m]} & {s['repo_count']} & "
            f"{s['mean_delta_pkg']:.3f} [{s['mean_delta_pkg_ci95'][0]:.3f}, {s['mean_delta_pkg_ci95'][1]:.3f}] & "
            f"{beta:.2f} & "
            f"{s.get('model_rate', 0):.2f} & "
            f"{s.get('dataset_rate', 0):.2f} & "
            f"{s.get('service_rate', 0):.2f} & "
            f"\\textbf{{{s.get('runtime_rate', 0):.2f}}} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table*}"])
    tex_path = TABLE_DIR / "h2_non_plateau.tex"
    tex_path.write_text("\n".join(lines) + "\n")
    print(f"Saved: {tex_path}")

    # Summary print
    print("\n=== H2 trajectory ===")
    for m in modes:
        s = summaries[m]
        print(f"  {MODE_LABELS[m]:<15} n={s['repo_count']:<4} "
              f"Δ_pkg={s['mean_delta_pkg']:.3f} [{s['mean_delta_pkg_ci95'][0]:.3f}, {s['mean_delta_pkg_ci95'][1]:.3f}]  "
              f"model={s.get('model_rate', 0)*100:.0f}%  "
              f"dataset={s.get('dataset_rate', 0)*100:.0f}%  "
              f"service={s.get('service_rate', 0)*100:.0f}%")


if __name__ == "__main__":
    main()
