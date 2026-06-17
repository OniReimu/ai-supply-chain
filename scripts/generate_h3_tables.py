#!/usr/bin/env python3
"""
Generate H3 LaTeX tables for the paper (protocol §6.3).

Produces:
  paper/tables/h3_divergence_overview.tex   (3 units × overall + 4 types with Wilson CIs)
  paper/tables/h3_per_category.tex          (5-label breakdown × 4 types)
  paper/tables/h3_divergence_by_type.tex    (compact type summary)
"""

from __future__ import annotations

import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from statistics import NormalDist

PROJECT_ROOT = Path(__file__).resolve().parent.parent
H3_DIR = PROJECT_ROOT / "data" / "h3_card_code_divergence" / "full"
TABLE_DIR = PROJECT_ROOT / "paper" / "tables"
TABLE_DIR.mkdir(parents=True, exist_ok=True)

TYPES = ["train", "infer", "toolkit", "eval"]
TYPE_LABELS = {
    "train": "Training",
    "infer": "Inference",
    "toolkit": "Toolkit",
    "eval": "Evaluation",
}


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


def pct_ci(k: int, n: int) -> str:
    if n == 0:
        return "--"
    lo, hi = wilson_ci(k, n)
    return f"{100*k/n:.1f} [{100*lo:.1f}, {100*hi:.1f}]"


def main():
    # Load data
    type_by_repo = {}
    with open(H3_DIR / "sample_91.csv") as f:
        for row in csv.DictReader(f):
            type_by_repo[row["full_name"]] = row["type"]

    labels = []
    with open(H3_DIR / "labels_final.csv") as f:
        for row in csv.DictReader(f):
            row["repo_type"] = type_by_repo.get(row["repo_full_name"], "unknown")
            labels.append(row)

    pairs = []
    with open(H3_DIR / "pairs.jsonl") as f:
        for line in f:
            pairs.append(json.loads(line))

    # ---- Table 1: divergence_overview (pair / artifact / repo × overall+per-type) ----
    # Pair-level
    pair_by_type = defaultdict(list)
    for r in labels:
        pair_by_type[r["repo_type"]].append(r)

    # Artifact-level (unique canonical_id × artifact_type)
    artifact_lvl = defaultdict(lambda: {"on_card": False, "on_code": False, "repos": set(), "label": None})
    for p in pairs:
        key = (p["canonical_id"], p["artifact_type"])
        artifact_lvl[key]["on_card"] |= p["on_card_side"]
        artifact_lvl[key]["on_code"] |= p["on_code_side"]
        artifact_lvl[key]["repos"].add(p["repo_full_name"])

    # Repo-level: repo has any divergent label
    repo_div = defaultdict(lambda: {"div": False, "type": None})
    for r in labels:
        repo_div[r["repo_full_name"]]["type"] = r["repo_type"]
        if r["label"] in ("missing", "ambiguous"):
            repo_div[r["repo_full_name"]]["div"] = True

    lines = [
        r"% H3 divergence overview: 3 units of analysis × overall + per-type",
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Card-code divergence rates at three units of analysis (Wilson 95\% CI), "
        r"stratified by H1 repository type. Divergence converges at 72--78\% across units, "
        r"exceeding the pre-registered 15--30\% expected band by 2--3$\times$.}",
        r"\label{tab:h3-divergence-overview}",
        r"\small",
        r"\begin{tabular}{lrrr}",
        r"\toprule",
        r"Stratum & Pair-level (\%) & Artifact-level (\%) & Repo-level (\%) \\",
        r"\midrule",
    ]

    for t in TYPES:
        # Pair
        sub = pair_by_type[t]
        n_pair = len(sub)
        div_pair = sum(1 for r in sub if r["label"] in ("missing", "ambiguous"))
        # Artifact (artifacts that involve this type; defined as any pair with that type)
        repos_of_type = {r for r in type_by_repo if type_by_repo[r] == t}
        artifact_subset = {k: v for k, v in artifact_lvl.items() if v["repos"] & repos_of_type}
        n_art = len(artifact_subset)
        div_art = sum(1 for v in artifact_subset.values() if not (v["on_card"] and v["on_code"]))
        # Repo
        repo_subset = [r for r in repo_div.values() if r["type"] == t]
        n_repo = len(repo_subset)
        div_repo = sum(1 for r in repo_subset if r["div"])

        lines.append(
            f"{TYPE_LABELS[t]} (n={n_pair}) & "
            f"{pct_ci(div_pair, n_pair)} & "
            f"{pct_ci(div_art, n_art)} & "
            f"{pct_ci(div_repo, n_repo)} \\\\"
        )

    # Overall row
    n_pair = len(labels)
    div_pair = sum(1 for r in labels if r["label"] in ("missing", "ambiguous"))
    n_art = len(artifact_lvl)
    div_art = sum(1 for v in artifact_lvl.values() if not (v["on_card"] and v["on_code"]))
    n_repo = len(repo_div)
    div_repo = sum(1 for r in repo_div.values() if r["div"])
    lines.append(r"\midrule")
    lines.append(
        f"\\textbf{{Overall}} & "
        f"\\textbf{{{pct_ci(div_pair, n_pair)}}} & "
        f"\\textbf{{{pct_ci(div_art, n_art)}}} & "
        f"\\textbf{{{pct_ci(div_repo, n_repo)}}} \\\\"
    )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    (TABLE_DIR / "h3_divergence_overview.tex").write_text("\n".join(lines) + "\n")
    print(f"Saved: {TABLE_DIR / 'h3_divergence_overview.tex'}")

    # ---- Table 2: per-category breakdown × type ----
    cats = [
        ("exact:direct", "Exact"),
        ("alias:alias_chain_bridge", "Alias"),
        ("missing:card_only", "Card-only (declared)"),
        ("missing:card_only_orphan", "Card-only (orphan)"),
        ("missing:code_only", "Code-only (undeclared)"),
        ("missing:code_only_orphan", "Code-only (orphan)"),
        ("missing:config_driven", "Config-driven"),
    ]

    lines = [
        r"% H3 label breakdown: 5 categories + sub-labels × 4 repo types",
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Label distribution per repository type. `Orphan' sub-labels identify "
        r"artifact IDs unresolvable on HuggingFace (deleted, private, or false-positive "
        r"extraction). Training repos show code-only dominance; toolkit and evaluation "
        r"show card-only dominance.}",
        r"\label{tab:h3-per-category}",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{4pt}",
        r"\begin{tabular}{lrrrrr}",
        r"\toprule",
        r"Category & Train (n=312) & Infer (n=204) & Toolkit (n=208) & Eval (n=124) & All (n=848) \\",
        r"\midrule",
    ]
    totals = Counter(f"{r['label']}:{r['sub_label']}" for r in labels)
    for cat_key, cat_label in cats:
        row = [cat_label]
        for t in TYPES:
            sub = pair_by_type[t]
            k = sum(1 for r in sub if f"{r['label']}:{r['sub_label']}" == cat_key)
            n = len(sub)
            row.append(f"{k} ({100*k/n:.1f}\\%)" if n else "--")
        k_all = totals.get(cat_key, 0)
        row.append(f"{k_all} ({100*k_all/len(labels):.1f}\\%)")
        lines.append(" & ".join(row) + r" \\")
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    (TABLE_DIR / "h3_per_category.tex").write_text("\n".join(lines) + "\n")
    print(f"Saved: {TABLE_DIR / 'h3_per_category.tex'}")

    # ---- Table 3: compact by-type summary (agreement/card-only/code-only + divergence CI) ----
    lines = [
        r"% H3 compact by-type summary",
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Card-code agreement vs divergence by repository type, over 848 "
        r"(repo $\times$ artifact) pairs in the dual-signal sample. Divergence = missing + "
        r"ambiguous; Wilson 95\% CI shown. Card-only and code-only dominance flip by type.}",
        r"\label{tab:h3-divergence-by-type}",
        r"\small",
        r"\begin{tabular}{lrrrrr}",
        r"\toprule",
        r"Type & n & Agreement (\%) & Card-only (\%) & Code-only (\%) & Divergence (\%) [95\% CI] \\",
        r"\midrule",
    ]

    for t in TYPES:
        sub = pair_by_type[t]
        n = len(sub)
        exact = sum(1 for r in sub if r["label"] == "exact")
        alias = sum(1 for r in sub if r["label"] == "alias")
        card_only = sum(1 for r in sub if r["label"] == "missing" and
                        r["sub_label"] in ("card_only", "card_only_orphan"))
        code_only = sum(1 for r in sub if r["label"] == "missing" and
                        r["sub_label"] in ("code_only", "code_only_orphan", "config_driven"))
        div = sum(1 for r in sub if r["label"] in ("missing", "ambiguous"))
        div_lo, div_hi = wilson_ci(div, n)
        agree = exact + alias
        lines.append(
            f"{TYPE_LABELS[t]} & {n} & "
            f"{100*agree/n:.1f} & {100*card_only/n:.1f} & {100*code_only/n:.1f} & "
            f"{100*div/n:.1f} [{100*div_lo:.1f}, {100*div_hi:.1f}] \\\\"
        )
    # Overall
    n = len(labels)
    exact = sum(1 for r in labels if r["label"] == "exact")
    alias = sum(1 for r in labels if r["label"] == "alias")
    card_only = sum(1 for r in labels if r["label"] == "missing" and
                    r["sub_label"] in ("card_only", "card_only_orphan"))
    code_only = sum(1 for r in labels if r["label"] == "missing" and
                    r["sub_label"] in ("code_only", "code_only_orphan", "config_driven"))
    div = sum(1 for r in labels if r["label"] in ("missing", "ambiguous"))
    div_lo, div_hi = wilson_ci(div, n)
    agree = exact + alias
    lines.append(r"\midrule")
    lines.append(
        f"\\textbf{{Overall}} & {n} & "
        f"\\textbf{{{100*agree/n:.1f}}} & \\textbf{{{100*card_only/n:.1f}}} & \\textbf{{{100*code_only/n:.1f}}} & "
        f"\\textbf{{{100*div/n:.1f} [{100*div_lo:.1f}, {100*div_hi:.1f}]}} \\\\"
    )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    (TABLE_DIR / "h3_divergence_by_type.tex").write_text("\n".join(lines) + "\n")
    print(f"Saved: {TABLE_DIR / 'h3_divergence_by_type.tex'}")

    print("\nAll 3 H3 LaTeX tables generated.")


if __name__ == "__main__":
    main()
