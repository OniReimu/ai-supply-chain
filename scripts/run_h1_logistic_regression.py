#!/usr/bin/env python3
"""
H1 logistic regression per pre-registered plan (docs/h1_inferential_plan.md).

Model family: binary logistic regression, one model per outcome.

Outcomes (Y1..Y6): uses_workflows / uses_runtime / uses_models / uses_datasets
                    / uses_services / uses_cards

Predictors (identical across 6 regressions; simplified from pre-reg plan):
  - type (4-level categorical; toolkit as reference)
  - log_stars = log10(stargazers_count + 1), centered
  - log_age_days = log10(days_since_created + 1), centered

Deviations from pre-registered plan (logged):
  - contributor_count and is_org_owned predictors DROPPED — not available in
    Tier B collected metadata. Disclosed in §7 Threats.

Multiple comparison: Benjamini-Hochberg FDR, q=0.05, across 6 outcomes × 3
type contrasts (vs toolkit) = 18 tests.

Outputs:
  data/h1_repo_typing_v1/regression_report.json
  data/h1_repo_typing_v1/regression_coefficients.csv
  paper/tables/h1_regression_table.tex
"""

from __future__ import annotations

import csv
import json
import math
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import statsmodels.api as sm

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LABELS_CSV = PROJECT_ROOT / "data" / "h1_repo_typing_v1" / "labels.csv"
TIER_B_METRICS = PROJECT_ROOT / "data" / "tier_b" / "derived_round12_full" / "repo_metrics.jsonl"
TIER_B_RAW = PROJECT_ROOT / "data" / "tier_b" / "raw_repos_round12_full"
OUT_DIR = PROJECT_ROOT / "data" / "h1_repo_typing_v1"
TABLE_DIR = PROJECT_ROOT / "paper" / "tables"
TABLE_DIR.mkdir(parents=True, exist_ok=True)

OUTCOMES = ["uses_workflows", "uses_runtime", "uses_models",
            "uses_datasets", "uses_services", "uses_cards"]
AI_TYPES = ["train", "infer", "toolkit", "eval"]
REFERENCE = "toolkit"  # largest category


def load_data() -> pd.DataFrame:
    # Load type labels
    labels = {}
    with open(LABELS_CSV) as f:
        for row in csv.DictReader(f):
            labels[row["full_name"]] = row["type"]

    # Load Tier B outcomes
    outcomes = {}
    stars = {}
    with open(TIER_B_METRICS) as f:
        for line in f:
            r = json.loads(line)
            fn = r["full_name"]
            outcomes[fn] = {k: bool(r.get(k, False)) for k in OUTCOMES}
            stars[fn] = int(r.get("stargazers_count") or 0)

    # Load created_at from raw repos (for log_age_days)
    created = {}
    now = datetime.now(timezone.utc)
    for fn in outcomes.keys():
        raw_path = TIER_B_RAW / (fn.replace("/", "__") + ".json")
        if not raw_path.exists():
            continue
        try:
            with open(raw_path) as f:
                d = json.load(f)
            c = d.get("repo", {}).get("created_at")
            if c:
                created_dt = datetime.fromisoformat(c.replace("Z", "+00:00"))
                age_days = (now - created_dt).days
                created[fn] = age_days
        except Exception:
            continue

    rows = []
    for fn, t in labels.items():
        if t not in AI_TYPES:
            continue
        if fn not in outcomes:
            continue
        rec = {"full_name": fn, "type": t, "stars": stars.get(fn, 0)}
        rec["age_days"] = created.get(fn, None)
        rec.update(outcomes[fn])
        rows.append(rec)

    df = pd.DataFrame(rows)
    df = df.dropna(subset=["age_days"])
    df["log_stars"] = np.log10(df["stars"].astype(float) + 1.0)
    df["log_age_days"] = np.log10(df["age_days"].astype(float) + 1.0)
    # Center continuous predictors
    df["log_stars_c"] = df["log_stars"] - df["log_stars"].mean()
    df["log_age_days_c"] = df["log_age_days"] - df["log_age_days"].mean()
    return df


def fit_one(df: pd.DataFrame, outcome: str) -> dict:
    """Fit logistic with HC1 robust SE; return per-coefficient stats."""
    # Design matrix: type dummies (toolkit ref) + continuous
    X_parts = [pd.DataFrame({"Intercept": np.ones(len(df))})]
    for t in [a for a in AI_TYPES if a != REFERENCE]:
        X_parts.append(pd.DataFrame({f"type_{t}": (df["type"] == t).astype(int).values}))
    X_parts.append(df[["log_stars_c", "log_age_days_c"]].reset_index(drop=True))
    X = pd.concat(X_parts, axis=1)
    y = df[outcome].astype(int).values

    # Fit with HC1 cov
    model = sm.Logit(y, X)
    try:
        res = model.fit(disp=False, cov_type="HC1", method="lbfgs", maxiter=200)
    except Exception as e:
        return {"error": str(e)}

    coef = {}
    for name in X.columns:
        if name not in res.params.index:
            continue
        ci = res.conf_int(alpha=0.05)
        coef[name] = {
            "coef": float(res.params[name]),
            "se": float(res.bse[name]),
            "z": float(res.tvalues[name]),
            "p": float(res.pvalues[name]),
            "ci_lo": float(ci.loc[name, 0]),
            "ci_hi": float(ci.loc[name, 1]),
        }
    try:
        prsquared = float(res.prsquared)
    except Exception:
        prsquared = float("nan")
    return {"coefficients": coef, "n": int(res.nobs), "pseudo_r2": prsquared,
            "llr_p": float(res.llr_pvalue)}


def bh_fdr(pvals: list[float], q: float = 0.05) -> list[bool]:
    """Benjamini-Hochberg FDR. Returns list of booleans (significant)."""
    n = len(pvals)
    order = sorted(range(n), key=lambda i: pvals[i])
    adj = [0.0] * n
    prev = 1.0
    for rank_from_top, i in enumerate(reversed(order), 1):
        k = n - rank_from_top + 1  # rank 1..n
        adj_k = pvals[i] * n / k
        adj[i] = min(prev, adj_k)
        prev = adj[i]
    return [adj[i] <= q for i in range(n)]


def main():
    df = load_data()
    print(f"Loaded {len(df)} AI-typed repos with complete data")
    print(f"Per-type n: {df['type'].value_counts().to_dict()}")

    results = {"outcomes": {}}
    type_pvals = []
    type_coefs_index = []

    for outc in OUTCOMES:
        r = fit_one(df, outc)
        results["outcomes"][outc] = r
        if "error" in r:
            print(f"  {outc}: ERROR {r['error']}")
            continue
        print(f"  {outc}: n={r['n']} pseudo-R²={r['pseudo_r2']:.3f}")
        for coef_name, stats in r["coefficients"].items():
            if coef_name.startswith("type_"):
                type_pvals.append(stats["p"])
                type_coefs_index.append((outc, coef_name))

    # FDR across 18 type-dummy tests
    significant = bh_fdr(type_pvals, q=0.05)
    results["fdr"] = {
        "q": 0.05,
        "method": "Benjamini-Hochberg",
        "tests": [
            {
                "outcome": outc,
                "contrast": f"{coef_name} vs {REFERENCE}",
                "p_raw": p,
                "significant_fdr": sig,
            }
            for (outc, coef_name), p, sig in zip(type_coefs_index, type_pvals, significant)
        ],
    }
    results["deviations_from_plan"] = [
        "Dropped log_contributor_count predictor — not available in Tier B metadata",
        "Dropped is_org_owned predictor — owner type not captured by crawler",
        "These deviations recorded in docs/h1_inferential_plan.md §9 Deviations log",
    ]

    out_path = OUT_DIR / "regression_report.json"
    out_path.write_text(json.dumps(results, indent=2))
    print(f"\nSaved: {out_path}")

    # Coefficient CSV
    csv_path = OUT_DIR / "regression_coefficients.csv"
    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["outcome", "coef_name", "coef", "se", "z", "p", "ci_lo", "ci_hi", "fdr_significant"])
        fdr_lookup = {(t["outcome"], t["contrast"].split(" vs ")[0]): t["significant_fdr"]
                      for t in results["fdr"]["tests"]}
        for outc in OUTCOMES:
            r = results["outcomes"][outc]
            if "error" in r:
                continue
            for name, s in r["coefficients"].items():
                fdr_flag = ""
                if name.startswith("type_"):
                    fdr_flag = "YES" if fdr_lookup.get((outc, name), False) else "no"
                w.writerow([outc, name, s["coef"], s["se"], s["z"], s["p"],
                            s["ci_lo"], s["ci_hi"], fdr_flag])
    print(f"Saved: {csv_path}")

    # LaTeX table: per-outcome × type-coefficient (log-odds)
    lines = [
        r"% H1 logistic regression coefficients (HC1 robust SE; BH-FDR q=0.05 across 18 tests)",
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Logistic regression of per-class artifact usage on repository type "
        r"(toolkit = reference), with log$_{10}$-transformed stars and age as controls. "
        r"HC1 robust standard errors; BH-FDR corrected $p$-values across 18 type-contrast "
        r"tests at $q=0.05$. Values are log-odds coefficients with 95\% CI. "
        r"\textbf{Bold} coefficients survive FDR correction.}",
        r"\label{tab:h1-regression}",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{4pt}",
        r"\begin{tabular}{l" + "c" * len(OUTCOMES) + "}",
        r"\toprule",
        r"Predictor & " + " & ".join(
            r"\textbf{" + o.replace("uses_", "") + r"}" for o in OUTCOMES) + r" \\",
        r"\midrule",
    ]
    predictors = [f"type_{t}" for t in AI_TYPES if t != REFERENCE] + ["log_stars_c", "log_age_days_c"]
    pred_labels = {
        "type_train": "Training",
        "type_infer": "Inference",
        "type_eval": "Evaluation",
        "log_stars_c": r"$\log_{10}$(stars)",
        "log_age_days_c": r"$\log_{10}$(age days)",
    }
    for pred in predictors:
        row = [pred_labels[pred]]
        for outc in OUTCOMES:
            r = results["outcomes"][outc]
            if "error" in r or pred not in r["coefficients"]:
                row.append("--")
                continue
            s = r["coefficients"][pred]
            sig = False
            if pred.startswith("type_"):
                sig = fdr_lookup.get((outc, pred), False)
            coef_str = f"{s['coef']:.2f} [{s['ci_lo']:.2f}, {s['ci_hi']:.2f}]"
            if sig:
                coef_str = r"\textbf{" + coef_str + "}"
            row.append(coef_str)
        lines.append(" & ".join(row) + r" \\")

    # Pseudo R² row
    row = [r"Pseudo $R^2$"]
    for outc in OUTCOMES:
        r = results["outcomes"][outc]
        if "error" in r:
            row.append("--")
        else:
            row.append(f"{r['pseudo_r2']:.3f}")
    lines.append(r"\midrule")
    lines.append(" & ".join(row) + r" \\")
    # n row
    row = [r"$n$"]
    for outc in OUTCOMES:
        r = results["outcomes"][outc]
        if "error" in r:
            row.append("--")
        else:
            row.append(f"{r['n']}")
    lines.append(" & ".join(row) + r" \\")
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])

    tex_path = TABLE_DIR / "h1_regression_table.tex"
    tex_path.write_text("\n".join(lines) + "\n")
    print(f"Saved: {tex_path}")

    # Concise console summary of FDR-significant type effects
    print("\n=== FDR-significant type contrasts (vs toolkit) ===")
    for t in results["fdr"]["tests"]:
        if t["significant_fdr"]:
            print(f"  {t['outcome']:<15} {t['contrast']:<30} p_raw={t['p_raw']:.4f}")


if __name__ == "__main__":
    main()
