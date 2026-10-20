#!/usr/bin/env python3
"""H4 recall-by-class as a grouped BAR chart with Wilson 95% CI error bars
(bars with error bars).
x = 7 artifact classes (package | identity | exec-context); 5 series =
4 classic SBOM tools + HF-metadata baseline. Typed-100 primary sample.
Classic CIs come straight from recall_with_cis.json; HF-meta CIs are recomputed
Wilson from the same per-class ground-truth n so they match Table-VI numbers.
One file = one figure; no in-figure title.
Use --layout single-column --output PATH for a 3.5-inch, two-panel PDF.
The default wide layout still writes the original PDF and PNG outputs.
"""
import argparse
import json, math
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
FIG = ROOT / "paper/figures/tool-ranking-collapse"
PAL = {"tan_dark": "#CB997E", "tan_mid": "#DDBEA9", "cream": "#FDE8D5",
       "sage_light": "#B8B7A3", "sage_mid": "#A5A58D", "sage_dark": "#6B705C",
       "ink": "#2F312B", "grid": "#D7D6CC"}
plt.rcParams.update({"font.size": 21, "axes.labelsize": 23, "xtick.labelsize": 21,
                     "ytick.labelsize": 19, "legend.fontsize": 19, "axes.linewidth": 1.6,
                     "figure.facecolor": "white", "axes.facecolor": "white"})


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return p, (c - h) / d, (c + h) / d


CLASSES = ["package", "model", "dataset", "service", "evaluation", "runtime", "workflow"]
CKEY = {"pip-audit": "pip_audit", "syft": "syft", "trivy": "trivy", "cdxgen": "cdxgen"}
SERIES = ["pip-audit", "syft", "trivy", "cdxgen", "hf-meta"]
COLOR = {"pip-audit": PAL["tan_mid"], "syft": PAL["tan_dark"], "trivy": PAL["sage_mid"],
         "cdxgen": PAL["sage_light"], "hf-meta": PAL["sage_dark"]}

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--layout", choices=["wide", "single-column"], default="wide")
parser.add_argument("--output", type=Path, help="Write only this PDF instead of the default PDF/PNG pair")
args = parser.parse_args()

cls = json.loads((ROOT / "data/tool_baseline_typed100/recall_with_cis.json").read_text())["by_class"]
ain = json.loads((ROOT / "data/h4_ai_native_baselines/tool_coverage_summary_ai_native_typed100.json").read_text())["class_summary"]

rec, lo, hi = {}, {}, {}
for s in SERIES:
    rec[s], lo[s], hi[s] = [], [], []
    for c in CLASSES:
        n = cls.get(c, {}).get("ground_truth_repos", 0)
        if s in CKEY:
            cell = cls.get(c, {}).get(CKEY[s], {})
            r = float(cell.get("recall", 0.0) or 0.0)
            wl = float(cell.get("wilson_lo", 0.0) or 0.0); wh = float(cell.get("wilson_hi", 0.0) or 0.0)
        else:  # hf-meta: recompute Wilson from typed-100 n to match Table VI
            r = float(ain.get(c, {}).get("hf_metadata_only_recall", 0.0) or 0.0)
            _, wl, wh = wilson(round(r * n), n)
        rec[s].append(r); lo[s].append(max(0.0, r - wl)); hi[s].append(max(0.0, wh - r))

if args.layout == "single-column":
    # 两面板只重排类别；所有柱高、区间和颜色沿用上面的原始计算。
    plt.rcParams.update({"font.size": 8, "axes.labelsize": 8,
                         "xtick.labelsize": 7.5, "ytick.labelsize": 7.5,
                         "legend.fontsize": 7.5, "axes.linewidth": 0.6})
    fig, axes = plt.subplots(2, 1, figsize=(3.5, 3.05))
    panels = [[0, 5, 6], [1, 2, 3, 4]]
    w = 0.16
    for ax, indices in zip(axes, panels):
        x = np.arange(len(indices))
        if indices[0] == 0:
            ax.axvspan(-0.5, 0.5, color=PAL["cream"], alpha=0.35, zorder=0)
            ax.axvspan(0.5, 2.5, color=PAL["sage_light"], alpha=0.22, zorder=0)
            layers = [(0, "package"), (1.5, "exec-context")]
        else:
            ax.axvspan(-0.5, 3.5, color=PAL["tan_mid"], alpha=0.18, zorder=0)
            layers = [(1.5, "identity layer")]
        for i, s in enumerate(SERIES):
            ax.bar(x + (i - 2) * w, np.array(rec[s])[indices], w,
                   color=COLOR[s], edgecolor=PAL["ink"], linewidth=0.4,
                   label=s, zorder=3,
                   yerr=[np.array(lo[s])[indices], np.array(hi[s])[indices]],
                   error_kw=dict(ecolor=PAL["ink"], lw=0.6, capsize=1.1, zorder=4))
        ax.set_xlim(-0.5, len(indices) - 0.5)
        ax.set_ylim(0, 1.05)
        ax.set_yticks([0, 0.5, 1.0])
        ax.set_xticks(x)
        ax.set_xticklabels([CLASSES[j].capitalize() for j in indices])
        ax.tick_params(length=2, width=0.6, pad=2)
        ax.grid(axis="y", linewidth=0.4, color=PAL["grid"], alpha=0.7)
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        for xx, lab in layers:
            ax.text(xx, 1.03, lab, transform=ax.get_xaxis_transform(), ha="center",
                    va="bottom", fontsize=7.5, style="italic", color=PAL["sage_dark"])
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, ncol=3, loc="upper center", bbox_to_anchor=(0.54, 1.0),
               frameon=False, handlelength=1.2, handletextpad=0.4, columnspacing=1.1)
    fig.supylabel("Recall (Wilson 95% CI)", x=0.015, fontsize=8)
    fig.subplots_adjust(left=0.17, right=0.99, bottom=0.09, top=0.78, hspace=0.55)
    # 固定页面宽度，避免 tight 裁边在 LaTeX 缩放时改变最终字号。
    save_options = {}
else:
    fig, ax = plt.subplots(figsize=(16, 4.8))
    x = np.arange(len(CLASSES)); w = 0.16
    # layer background shading: package | identity(4) | exec(2)
    ax.axvspan(-0.5, 0.5, color=PAL["cream"], alpha=0.35, zorder=0)
    ax.axvspan(0.5, 4.5, color=PAL["tan_mid"], alpha=0.18, zorder=0)
    ax.axvspan(4.5, 6.5, color=PAL["sage_light"], alpha=0.22, zorder=0)
    for i, s in enumerate(SERIES):
        off = (i - 2) * w
        ax.bar(x + off, rec[s], w, color=COLOR[s], edgecolor=PAL["ink"], linewidth=1.0,
               label=s, zorder=3,
               yerr=[lo[s], hi[s]], error_kw=dict(ecolor=PAL["ink"], lw=1.3, capsize=2.5, zorder=4))
    ax.set_ylim(0, 1.05)
    ax.set_xticks(x); ax.set_xticklabels([c.capitalize() for c in CLASSES])
    ax.set_ylabel("Recall (Wilson 95% CI)")
    ax.grid(axis="y", linewidth=0.6, color=PAL["grid"], alpha=0.7); ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)
    for xx, lab in [(0, "package"), (2.5, "identity layer"), (5.5, "exec-context")]:
        ax.text(xx, 1.0, lab, ha="center", va="top", fontsize=18, style="italic", color=PAL["sage_dark"])
    ax.legend(ncol=5, loc="upper center", bbox_to_anchor=(0.5, 1.16), frameon=False)
    fig.tight_layout()
    save_options = {"bbox_inches": "tight"}

if args.output is not None:
    fig.savefig(args.output, **save_options)
else:
    fig.savefig(FIG / "recall_bars_typed100.pdf", **save_options)
    fig.savefig(FIG / "recall_bars_typed100.png", dpi=160, **save_options)
print("package:", {s: round(rec[s][0], 2) for s in SERIES})
print("model:", {s: round(rec[s][1], 2) for s in SERIES}, " dataset:", {s: round(rec[s][2], 2) for s in SERIES})
print("runtime trivy:", round(rec["trivy"][5], 2), " workflow syft:", round(rec["syft"][6], 2))
