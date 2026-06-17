#!/usr/bin/env python3
"""
Generate H4 figure: tool-ranking collapse across abstraction layers.

Two-panel layout matching paper's earth-tone palette + rcParams conventions.

Left panel:  per-tool recall on PACKAGE class — shows classic SBOM tools separate
             (pip-audit 0.30 -> cdxgen 0.97), pkg+card hits 1.00. 3x spread.
Right panel: 6 AI classes grouped into (i) AI-identity {model, dataset, service,
             evaluation} where tools collapse to near-zero, and (ii) execution-context
             {runtime, workflow} where single classic tools partially catch via
             file-name heuristics (trivy -> Dockerfile, syft -> YAML). AI-native
             baselines partially recover model/dataset but still fail on the rest.

Output: paper/figures/tool-ranking-collapse/figure.{pdf,png}
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Rectangle

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"
FIG_DIR = PROJECT_DIR / "paper" / "figures" / "tool-ranking-collapse"
FIG_DIR.mkdir(parents=True, exist_ok=True)

# Palette — identical to generate_paper_assets.py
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

# Same rcParams as the rest of the paper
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


def safe(d, k, default=0.0):
    return d.get(k, default) or 0.0


def load_summaries():
    base = json.loads((DATA_DIR / "tool_baseline_30" / "tool_coverage_summary.json").read_text())
    ext = json.loads((DATA_DIR / "tool_baseline_30_ext" / "tool_coverage_summary_ext.json").read_text())
    ai = json.loads((DATA_DIR / "h4_ai_native_baselines" / "tool_coverage_summary_ai_native.json").read_text())

    tools = ["pip-audit", "syft", "cdxgen", "trivy", "hf-meta", "card", "pkg+card"]

    package_cls = "package"
    # Identity classes first, then execution-context
    identity_classes = ["model", "dataset", "service", "evaluation"]
    exec_classes = ["runtime", "workflow"]
    ai_classes = identity_classes + exec_classes

    pkg_recall = {
        "pip-audit": safe(base["class_summary"][package_cls], "pip_audit_recall"),
        "syft": safe(base["class_summary"][package_cls], "syft_recall"),
        "cdxgen": safe(ext["class_summary"][package_cls], "cdxgen_recall"),
        "trivy": safe(ext["class_summary"][package_cls], "trivy_recall"),
        "hf-meta": safe(ai["class_summary"][package_cls], "hf_metadata_only_recall"),
        "card": safe(ai["class_summary"][package_cls], "card_only_recall"),
        "pkg+card": safe(ai["class_summary"][package_cls], "package_plus_card_recall"),
    }

    ai_recall = {tool: {} for tool in tools}
    for cls in ai_classes:
        base_cls = base["class_summary"].get(cls, {})
        ext_cls = ext["class_summary"].get(cls, {})
        ai_cls = ai["class_summary"].get(cls, {})
        ai_recall["pip-audit"][cls] = safe(base_cls, "pip_audit_recall")
        ai_recall["syft"][cls] = safe(base_cls, "syft_recall")
        ai_recall["cdxgen"][cls] = safe(ext_cls, "cdxgen_recall")
        ai_recall["trivy"][cls] = safe(ext_cls, "trivy_recall")
        ai_recall["hf-meta"][cls] = safe(ai_cls, "hf_metadata_only_recall")
        ai_recall["card"][cls] = safe(ai_cls, "card_only_recall")
        ai_recall["pkg+card"][cls] = safe(ai_cls, "package_plus_card_recall")

    return tools, pkg_recall, identity_classes, exec_classes, ai_recall


def make_figure():
    tools, pkg_recall, identity_classes, exec_classes, ai_recall = load_summaries()
    ai_classes = identity_classes + exec_classes

    tool_colors = {
        "pip-audit": PALETTE["tan_mid"],
        "syft": PALETTE["tan_dark"],
        "cdxgen": PALETTE["sage_light"],
        "trivy": PALETTE["sage_mid"],
        "hf-meta": PALETTE["sage_dark"],
        "card": PALETTE["ink"],
        "pkg+card": PALETTE["cream"],
    }

    # ========= Panel (a): package recall =========
    fig_a, axL = plt.subplots(figsize=(8, 7.5))
    x_pkg = np.arange(len(tools))
    vals_pkg = [pkg_recall[t] for t in tools]
    bars = axL.bar(
        x_pkg, vals_pkg,
        color=[tool_colors[t] for t in tools],
        edgecolor=PALETTE["ink"],
        linewidth=[2.5 if t == "pkg+card" else 1.2 for t in tools],
    )
    for bar, v in zip(bars, vals_pkg):
        if v > 0.02:
            axL.text(bar.get_x() + bar.get_width() / 2, v + 0.025, f"{v:.2f}",
                     ha="center", va="bottom", fontsize=22, color=PALETTE["ink"])
    axL.text(4.5, 0.02, "0", ha="center", va="bottom", fontsize=22, color=PALETTE["ink"])

    axL.set_ylim(0, 1.18)
    axL.set_xticks(x_pkg)
    axL.set_xticklabels(tools, rotation=30, ha="right")
    axL.set_ylabel("Recall (package class)")
    axL.grid(axis="y", linewidth=0.6, color=PALETTE["grid"], alpha=0.7)
    axL.set_axisbelow(True)
    axL.spines["top"].set_visible(False)
    axL.spines["right"].set_visible(False)

    axL.annotate(
        "3× spread (0.30–0.97)",
        xy=(0.05, 0.95), xycoords="axes fraction",
        fontsize=22, color=PALETTE["sage_dark"], ha="left", va="top",
    )

    for ext, kwargs in (("pdf", {}), ("png", {"dpi": 180})):
        out = FIG_DIR / f"panel_a_package.{ext}"
        fig_a.savefig(out, **kwargs)
        print(f"Wrote {out}")
    plt.close(fig_a)

    # ========= Panel (b): AI classes grouped bars =========
    fig_b, axR = plt.subplots(figsize=(15, 7.5))
    n_classes = len(ai_classes)
    n_tools = len(tools)
    width = 0.11
    offsets = np.linspace(-(n_tools - 1) / 2 * width, (n_tools - 1) / 2 * width, n_tools)
    x_ai = np.arange(n_classes)

    axR.axvspan(-0.5, len(identity_classes) - 0.5, alpha=0.15, color=PALETTE["tan_mid"], zorder=0)
    axR.axvspan(len(identity_classes) - 0.5, len(ai_classes) - 0.5, alpha=0.15, color=PALETTE["sage_light"], zorder=0)

    for i, tool in enumerate(tools):
        vals = [ai_recall[tool][cls] for cls in ai_classes]
        axR.bar(
            x_ai + offsets[i], vals, width,
            color=tool_colors[tool], label=tool,
            edgecolor=PALETTE["ink"],
            linewidth=2.2 if tool == "pkg+card" else 1.0,
            zorder=2,
        )

    axR.set_ylim(0, 1.12)
    axR.set_xticks(x_ai)
    axR.set_xticklabels([c.capitalize() for c in ai_classes])
    axR.set_ylabel("Recall")
    axR.grid(axis="y", linewidth=0.6, color=PALETTE["grid"], alpha=0.7)
    axR.set_axisbelow(True)
    axR.spines["top"].set_visible(False)
    axR.spines["right"].set_visible(False)

    axR.text(
        (len(identity_classes) - 1) / 2, 1.03,
        "AI-identity (all tools collapse)",
        ha="center", va="bottom", fontsize=22, color=PALETTE["sage_dark"], style="italic",
    )
    axR.text(
        len(identity_classes) + (len(exec_classes) - 1) / 2, 1.03,
        "Execution-context (single-tool)",
        ha="center", va="bottom", fontsize=22, color=PALETTE["sage_dark"], style="italic",
    )

    axR.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, -0.14),
        ncol=7,
        frameon=False,
        handletextpad=0.3,
        columnspacing=0.9,
    )

    for ext, kwargs in (("pdf", {}), ("png", {"dpi": 180})):
        out = FIG_DIR / f"panel_b_ai_classes.{ext}"
        fig_b.savefig(out, **kwargs)
        print(f"Wrote {out}")
    plt.close(fig_b)


if __name__ == "__main__":
    make_figure()
