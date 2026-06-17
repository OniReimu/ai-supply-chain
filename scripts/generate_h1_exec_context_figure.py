#!/usr/bin/env python3
"""
Generate H1 figure: execution-context inversion (with training-repo exception).

Left panel:  per-type aggregate — exec-context (workflow∪runtime) vs AI-identity
             (model∪dataset∪service∪cards). Annotated with training-repo INVERSION
             callout.
Right panel: per-type × per-class prevalence heatmap (7 classes × 4 types) using
             paper's standard earth-tone cmap.

Output: paper/figures/h1-exec-context-inversion/figure.{pdf,png}

Data sources:
  - data/h1_repo_typing_v1/labels.csv (H1 repo types, 1000 repos)
  - data/tier_b/derived_round12_full/repo_metrics.jsonl (per-repo uses_* ground truth)
"""

import csv
import json
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import LinearSegmentedColormap

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"
FIG_DIR = PROJECT_DIR / "paper" / "figures" / "h1-exec-context-inversion"
FIG_DIR.mkdir(parents=True, exist_ok=True)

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

HEATMAP_CMAP = LinearSegmentedColormap.from_list(
    "ai_supply_chain_earth",
    [PALETTE["cream"], PALETTE["tan_mid"], PALETTE["sage_light"], PALETTE["sage_mid"], PALETTE["sage_dark"]],
)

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


def load_data():
    labels = {}
    with open(DATA_DIR / "h1_repo_typing_v1" / "labels.csv") as f:
        r = csv.DictReader(f)
        for row in r:
            labels[row["full_name"]] = row["type"]

    metrics = {}
    with open(DATA_DIR / "tier_b" / "derived_round12_full" / "repo_metrics.jsonl") as f:
        for line in f:
            d = json.loads(line)
            metrics[d["full_name"]] = d
    return labels, metrics


def compute_prevalence(labels, metrics, types, classes):
    by_type = defaultdict(lambda: defaultdict(int))
    totals = defaultdict(int)
    for fn, t in labels.items():
        if t not in types:
            continue
        m = metrics.get(fn)
        if not m:
            continue
        totals[t] += 1
        for c in classes:
            if m.get(c):
                by_type[t][c] += 1
    return by_type, totals


def compute_aggregate(labels, metrics, types):
    """Exec-context = workflow|runtime; AI-identity = model|dataset|service|cards."""
    result = {}
    for t in types:
        repos_t = [fn for fn, lt in labels.items() if lt == t and fn in metrics]
        n = len(repos_t)
        if n == 0:
            result[t] = (0.0, 0.0, 0)
            continue
        exec_any = sum(1 for fn in repos_t if metrics[fn].get("uses_workflows") or metrics[fn].get("uses_runtime"))
        id_any = sum(1 for fn in repos_t if metrics[fn].get("uses_models") or metrics[fn].get("uses_datasets") or metrics[fn].get("uses_services") or metrics[fn].get("uses_cards"))
        result[t] = (exec_any / n, id_any / n, n)
    return result


def make_figure():
    labels, metrics = load_data()
    types = ["toolkit", "infer", "eval", "train"]  # order: highest-N first, training last to contrast
    type_labels = {"toolkit": "Tkit", "infer": "Infer", "eval": "Eval", "train": "Train"}

    classes = ["uses_workflows", "uses_runtime", "uses_models", "uses_datasets", "uses_services", "uses_cards", "uses_packages"]
    class_labels = ["workflow", "runtime", "model", "dataset", "service", "card", "package"]

    by_type, totals = compute_prevalence(labels, metrics, types, classes)
    aggregate = compute_aggregate(labels, metrics, types)

    # ========= Panel (a): aggregate per-type (exec-ctx vs AI-id) =========
    fig_a, axL = plt.subplots(figsize=(5.4, 3.7))
    x = np.arange(len(types))
    w = 0.38
    vals_exec = [aggregate[t][0] for t in types]
    vals_id = [aggregate[t][1] for t in types]
    ns = [aggregate[t][2] for t in types]

    train_idx = types.index("train")
    axL.axvspan(train_idx - 0.5, train_idx + 0.5, color=PALETTE["tan_mid"], alpha=0.25, zorder=0)

    axL.bar(x - w / 2, vals_exec, w, color=PALETTE["sage_mid"],
            edgecolor=PALETTE["ink"], linewidth=1.2, label="Exec-context", zorder=2)
    axL.bar(x + w / 2, vals_id, w, color=PALETTE["tan_dark"],
            edgecolor=PALETTE["ink"], linewidth=1.2, label="AI-identity", zorder=2)

    for i, (ve, vi) in enumerate(zip(vals_exec, vals_id)):
        axL.text(i - w / 2, ve + 0.02, f"{ve*100:.0f}%", ha="center", va="bottom", fontsize=22, color=PALETTE["ink"])
        axL.text(i + w / 2, vi + 0.02, f"{vi*100:.0f}%", ha="center", va="bottom", fontsize=22, color=PALETTE["ink"])

    axL.set_xticks(x)
    axL.set_xticklabels([type_labels[t] for t in types], fontsize=18)
    axL.set_ylim(0, 1.12)
    axL.set_ylabel("Prevalence")
    axL.grid(axis="y", linewidth=0.6, color=PALETTE["grid"], alpha=0.7)
    axL.set_axisbelow(True)
    axL.spines["top"].set_visible(False)
    axL.spines["right"].set_visible(False)
    axL.legend(loc="upper left", bbox_to_anchor=(0.0, -0.15), ncol=1, frameon=False)

    axL.annotate(
        "training inverts:\nAI-identity > exec-context",
        xy=(train_idx + w / 2, vals_id[train_idx] + 0.02),
        xytext=(train_idx - 1.4, 0.85),
        fontsize=20, color=PALETTE["sage_dark"],
        arrowprops=dict(arrowstyle="->", color=PALETTE["sage_dark"], lw=1.5),
    )

    for ext, kwargs in (("pdf", {}), ("png", {"dpi": 180})):
        out = FIG_DIR / f"panel_a_aggregate.{ext}"
        fig_a.savefig(out, **kwargs)
        print(f"Wrote {out}")
    plt.close(fig_a)

    # ========= Panel (b): heatmap per type × per class =========
    fig_b, axR = plt.subplots(figsize=(6.8, 4.6))
    mat = np.zeros((len(classes), len(types)))
    for ci, c in enumerate(classes):
        for ti, t in enumerate(types):
            n = totals[t]
            mat[ci, ti] = by_type[t][c] / n if n > 0 else 0.0

    im = axR.imshow(mat, cmap=HEATMAP_CMAP, aspect="auto", vmin=0, vmax=1.0)
    for ci, c in enumerate(classes):
        for ti, t in enumerate(types):
            v = mat[ci, ti]
            color = PALETTE["ink"] if v < 0.5 else "white"
            axR.text(ti, ci, f"{v*100:.0f}%", ha="center", va="center", color=color, fontsize=22)

    axR.set_xticks(np.arange(len(types)))
    axR.set_xticklabels([f"{type_labels[t]}\n(n={totals[t]})" for t in types], fontsize=22)
    axR.set_yticks(np.arange(len(classes)))
    axR.set_yticklabels(class_labels, fontsize=22)

    axR.axhline(1.5, color=PALETTE["ink"], linewidth=1.8)
    axR.text(len(types) - 0.4, 0.5, "exec-ctx", rotation=-90, va="center", fontsize=18, color=PALETTE["sage_dark"])
    axR.text(len(types) - 0.4, (len(classes) - 1 + 2) / 2, "AI-identity + package", rotation=-90, va="center", fontsize=18, color=PALETTE["sage_dark"])

    cbar = fig_b.colorbar(im, ax=axR, fraction=0.03, pad=0.02)
    cbar.ax.tick_params(labelsize=16)

    for ext, kwargs in (("pdf", {}), ("png", {"dpi": 180})):
        out = FIG_DIR / f"panel_b_heatmap.{ext}"
        fig_b.savefig(out, **kwargs)
        print(f"Wrote {out}")
    plt.close(fig_b)


if __name__ == "__main__":
    make_figure()
