#!/usr/bin/env python3
"""H4 tool-ranking-collapse figure on the typed-100 PRIMARY sample, laid out to MIRROR Fig.2 (H1):
   panel (a) = package-recall bar chart (like H1 panel_a, figsize 10x7.5 -> 0.42 col)
   panel (b) = tools x non-package-classes recall HEATMAP (like H1 panel_b, figsize 13x7.5 -> 0.55 col)

Data:
  - classic tools: data/tool_baseline_typed100/recall_with_cis.json  (by_class[cls][tool].recall)
  - AI-native:    data/h4_ai_native_baselines/tool_coverage_summary_ai_native_typed100.json
Output: paper/figures/tool-ranking-collapse/panel_{a,b}_typed100.{pdf,png}
"""
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import LinearSegmentedColormap

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"
FIG_DIR = PROJECT_DIR / "paper" / "figures" / "tool-ranking-collapse"

PALETTE = {"tan_dark": "#CB997E", "tan_mid": "#DDBEA9", "cream": "#FDE8D5",
           "sage_light": "#B8B7A3", "sage_mid": "#A5A58D", "sage_dark": "#6B705C",
           "ink": "#2F312B", "grid": "#D7D6CC"}
HEATMAP_CMAP = LinearSegmentedColormap.from_list(
    "ai_supply_chain_earth",
    [PALETTE["cream"], PALETTE["tan_mid"], PALETTE["sage_light"], PALETTE["sage_mid"], PALETTE["sage_dark"]])

plt.rcParams.update({
    "font.size": 26, "axes.labelsize": 28, "xtick.labelsize": 24, "ytick.labelsize": 24,
    "legend.fontsize": 22, "axes.linewidth": 2.0, "lines.linewidth": 3.0,
    "figure.facecolor": "white", "axes.facecolor": "white",
    "savefig.bbox": "tight", "savefig.pad_inches": 0.05,
})

TOOLS = ["pip-audit", "syft", "cdxgen", "trivy", "hf-meta", "card", "pkg+card"]
IDENTITY = ["model", "dataset", "service", "evaluation"]
EXECCTX = ["runtime", "workflow"]
AI_CLASSES = IDENTITY + EXECCTX
CLASSIC_KEY = {"pip-audit": "pip_audit", "syft": "syft", "cdxgen": "cdxgen", "trivy": "trivy"}
AINATIVE_KEY = {"hf-meta": "hf_metadata_only_recall", "card": "card_only_recall", "pkg+card": "package_plus_card_recall"}


def load():
    cis = json.loads((DATA_DIR / "tool_baseline_typed100" / "recall_with_cis.json").read_text())["by_class"]
    ain = json.loads((DATA_DIR / "h4_ai_native_baselines" / "tool_coverage_summary_ai_native_typed100.json").read_text())["class_summary"]

    def recall(cls, tool):
        if tool in AINATIVE_KEY:
            return float(ain.get(cls, {}).get(AINATIVE_KEY[tool], 0.0) or 0.0)
        return float(cis.get(cls, {}).get(CLASSIC_KEY[tool], {}).get("recall", 0.0) or 0.0)

    pkg = {t: recall("package", t) for t in TOOLS}
    ai = {t: {c: recall(c, t) for c in AI_CLASSES} for t in TOOLS}
    return pkg, ai


def main():
    pkg_recall, ai_recall = load()
    colors = {"pip-audit": PALETTE["tan_mid"], "syft": PALETTE["tan_dark"], "cdxgen": PALETTE["sage_light"],
              "trivy": PALETTE["sage_mid"], "hf-meta": PALETTE["sage_dark"], "card": PALETTE["ink"], "pkg+card": PALETTE["cream"]}
    pkg_vals = [pkg_recall[t] for t in TOOLS]
    lo = min(pkg_recall[t] for t in ["pip-audit", "syft", "cdxgen", "trivy"])
    hi = max(pkg_recall[t] for t in ["pip-audit", "syft", "cdxgen", "trivy"])

    # ===== Panel (a): package recall bars. Small figsize so on-page fonts stay legible at 0.42 single-col. =====
    fig_a, axL = plt.subplots(figsize=(5.0, 4.2))
    x = np.arange(len(TOOLS))
    bars = axL.bar(x, pkg_vals, color=[colors[t] for t in TOOLS], edgecolor=PALETTE["ink"],
                   linewidth=[2.5 if t == "pkg+card" else 1.2 for t in TOOLS])
    for b, v in zip(bars, pkg_vals):
        if v > 0.02:
            axL.text(b.get_x() + b.get_width() / 2, v + 0.025, f"{v:.2f}", ha="center", va="bottom", fontsize=22, color=PALETTE["ink"])
    axL.set_ylim(0, 1.18)
    axL.set_xticks(x); axL.set_xticklabels(TOOLS, rotation=30, ha="right")
    axL.set_ylabel("Recall (package class)")
    axL.grid(axis="y", linewidth=0.6, color=PALETTE["grid"], alpha=0.7); axL.set_axisbelow(True)
    axL.spines["top"].set_visible(False); axL.spines["right"].set_visible(False)
    axL.annotate(f"3$\\times$ spread ({lo:.2f}–{hi:.2f})", xy=(0.04, 0.96), xycoords="axes fraction",
                 fontsize=22, color=PALETTE["sage_dark"], ha="left", va="top")
    for e, kw in (("pdf", {}), ("png", {"dpi": 180})):
        fig_a.savefig(FIG_DIR / f"panel_a_typed100.{e}", **kw)
    plt.close(fig_a)

    # ===== Panel (b): tools x non-package classes recall HEATMAP. Small figsize for legible on-page fonts at 0.55 single-col. =====
    fig_b, axR = plt.subplots(figsize=(6.8, 4.6))
    mat = np.array([[ai_recall[t][c] for c in AI_CLASSES] for t in TOOLS])  # rows=tools, cols=classes
    im = axR.imshow(mat, cmap=HEATMAP_CMAP, aspect="auto", vmin=0, vmax=1.0)
    for ti in range(len(TOOLS)):
        for ci in range(len(AI_CLASSES)):
            v = mat[ti, ci]
            color = PALETTE["ink"] if v < 0.5 else "white"
            axR.text(ci, ti, ("0" if v == 0 else f"{int(v*100 + 0.5)}"), ha="center", va="center", color=color, fontsize=22)
    axR.set_xticks(np.arange(len(AI_CLASSES)))
    axR.set_xticklabels([c.capitalize() for c in AI_CLASSES], rotation=30, ha="right", fontsize=22)
    axR.set_yticks(np.arange(len(TOOLS)))
    axR.set_yticklabels(TOOLS, fontsize=22)
    # divider between identity classes and execution-context classes
    axR.axvline(len(IDENTITY) - 0.5, color=PALETTE["ink"], linewidth=2.0)
    axR.text((len(IDENTITY) - 1) / 2, -0.75, "AI-identity", ha="center", va="bottom", fontsize=20, color=PALETTE["sage_dark"], style="italic")
    axR.text(len(IDENTITY) + (len(EXECCTX) - 1) / 2, -0.75, "Exec-ctx", ha="center", va="bottom", fontsize=20, color=PALETTE["sage_dark"], style="italic")
    cbar = fig_b.colorbar(im, ax=axR, fraction=0.04, pad=0.02)
    cbar.ax.tick_params(labelsize=16)
    for e, kw in (("pdf", {}), ("png", {"dpi": 180})):
        fig_b.savefig(FIG_DIR / f"panel_b_typed100.{e}", **kw)
    plt.close(fig_b)
    print(f"package recall: {{ {', '.join(f'{t}={pkg_recall[t]:.2f}' for t in TOOLS)} }}; spread {lo:.2f}-{hi:.2f}")
    print("heatmap rows(tools) x cols(classes):", mat.shape)
    print("wrote panel_a (bars 10x7.5) + panel_b (heatmap 13x7.5)")


if __name__ == "__main__":
    main()
