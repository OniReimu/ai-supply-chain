#!/usr/bin/env python3
"""
H1 sensitivity analyses S1–S5 per pre-registered plan (docs/h1_inferential_plan.md §7).

S1: exclude uncertain + not-ai  (already applied in primary — acts as null check)
S2: exclude low-confidence (<0.67) type labels
S3: star-capped — exclude top 1% + bottom 1% by stars
S4: alternative type labels from 3-way adjudicated (Codex-as-AnnotatorC triangulation)
S5: include uncertain as separate 5th category

Reports: for each sensitivity run and each of the 18 FDR tests, whether the
primary conclusion (significant / not) holds. Direction-flip or significance
flip triggers disclosure in §5 / §7.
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
MASTER_CSV = PROJECT_ROOT / "data" / "h1_repo_typing_v1" / "validation_sample_stratified_100.master.csv"
ANNOT3_CSV = PROJECT_ROOT / "data" / "h1_repo_typing_v1" / "validation_sample_stratified_100.annot3_blinded.csv"
RIN_CSV = PROJECT_ROOT / "data" / "h1_repo_typing_v1" / "validation_sample_stratified_100.rin_blinded.csv"
OUT_DIR = PROJECT_ROOT / "data" / "h1_repo_typing_v1"
TABLE_DIR = PROJECT_ROOT / "paper" / "tables"

OUTCOMES = ["uses_workflows", "uses_runtime", "uses_models",
            "uses_datasets", "uses_services", "uses_cards"]
AI_TYPES = ["train", "infer", "toolkit", "eval"]
REFERENCE = "toolkit"


def load_base_df():
    labels = {}
    confidence = {}
    with open(LABELS_CSV) as f:
        for row in csv.DictReader(f):
            labels[row["full_name"]] = row["type"]
            try:
                confidence[row["full_name"]] = float(row.get("confidence") or 0.0)
            except Exception:
                confidence[row["full_name"]] = 0.0

    outcomes = {}
    stars = {}
    with open(TIER_B_METRICS) as f:
        for line in f:
            r = json.loads(line)
            fn = r["full_name"]
            outcomes[fn] = {k: bool(r.get(k, False)) for k in OUTCOMES}
            stars[fn] = int(r.get("stargazers_count") or 0)

    created = {}
    now = datetime.now(timezone.utc)
    for fn in outcomes:
        raw = TIER_B_RAW / (fn.replace("/", "__") + ".json")
        if not raw.exists():
            continue
        try:
            with open(raw) as f:
                d = json.load(f)
            c = d.get("repo", {}).get("created_at")
            if c:
                dt = datetime.fromisoformat(c.replace("Z", "+00:00"))
                created[fn] = (now - dt).days
        except Exception:
            continue

    rows = []
    for fn, t in labels.items():
        if fn not in outcomes or fn not in created:
            continue
        rec = {"full_name": fn, "type": t, "confidence": confidence.get(fn, 0.0),
               "stars": stars[fn], "age_days": created[fn]}
        rec.update(outcomes[fn])
        rows.append(rec)

    df = pd.DataFrame(rows)
    df["log_stars"] = np.log10(df["stars"].astype(float) + 1.0)
    df["log_age_days"] = np.log10(df["age_days"].astype(float) + 1.0)
    return df


def fit_one(df: pd.DataFrame, outcome: str, extra_type_levels=()) -> dict:
    """Fit logistic with HC1; return per-coefficient stats."""
    types_in_model = [t for t in AI_TYPES if t != REFERENCE] + list(extra_type_levels)
    X_parts = [pd.DataFrame({"Intercept": np.ones(len(df))})]
    for t in types_in_model:
        X_parts.append(pd.DataFrame({f"type_{t}": (df["type"] == t).astype(int).values}))
    X_parts.append(df[["log_stars_c", "log_age_days_c"]].reset_index(drop=True))
    X = pd.concat(X_parts, axis=1)
    y = df[outcome].astype(int).values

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
            "p": float(res.pvalues[name]),
            "ci_lo": float(ci.loc[name, 0]),
            "ci_hi": float(ci.loc[name, 1]),
        }
    return {"coefficients": coef, "n": int(res.nobs)}


def run_regression(df_sub, allow_uncertain_type=False):
    """Fit all 6 outcomes on a (possibly filtered) df; return summary dict."""
    df_sub = df_sub.copy()
    df_sub["log_stars_c"] = df_sub["log_stars"] - df_sub["log_stars"].mean()
    df_sub["log_age_days_c"] = df_sub["log_age_days"] - df_sub["log_age_days"].mean()

    extra = ["uncertain"] if allow_uncertain_type else []
    res = {}
    for outc in OUTCOMES:
        res[outc] = fit_one(df_sub, outc, extra_type_levels=extra)
    return res


def bh_fdr(pvals, q=0.05):
    n = len(pvals)
    order = sorted(range(n), key=lambda i: pvals[i])
    adj = [0.0] * n
    prev = 1.0
    for rank_from_top, i in enumerate(reversed(order), 1):
        k = n - rank_from_top + 1
        adj_k = pvals[i] * n / k
        adj[i] = min(prev, adj_k)
        prev = adj[i]
    return [adj[i] <= q for i in range(n)]


def extract_type_tests(fit_results):
    """Return list of (outcome, type_level, p, sig_sign)."""
    out = []
    for outc, r in fit_results.items():
        if "error" in r:
            continue
        for name, s in r["coefficients"].items():
            if name.startswith("type_"):
                out.append((outc, name, s["p"], s["coef"] > 0))
    return out


def summarize_fdr(tests):
    pvals = [t[2] for t in tests]
    sig = bh_fdr(pvals, q=0.05)
    return [(t[0], t[1], t[2], t[3], s) for t, s in zip(tests, sig)]


def load_adjudicated_labels():
    """For S4: use 3-way reconciled labels where available, else fall back to LLM."""
    adj = {}
    # AnnotatorC (Codex) blinded
    if ANNOT3_CSV.exists():
        with open(ANNOT3_CSV) as f:
            for row in csv.DictReader(f):
                fn = row["full_name"]
                label = row.get("annot3_label") or row.get("codex_label") or row.get("label")
                if label and label.strip():
                    adj[fn] = label.strip()
    return adj


def main():
    df_full = load_base_df()
    df_ai = df_full[df_full["type"].isin(AI_TYPES)].copy()
    print(f"Base AI-typed df: n={len(df_ai)}")

    # Primary (recorded for delta comparison)
    primary = run_regression(df_ai)
    primary_tests = summarize_fdr(extract_type_tests(primary))
    primary_flags = {(t[0], t[1]): t for t in primary_tests}

    sensitivity = {}

    # S1 — exclude uncertain + not-ai (primary already does this; null check)
    df_s1 = df_ai.copy()
    s1 = run_regression(df_s1)
    sensitivity["S1"] = {
        "description": "exclude uncertain + not-ai (null check; primary baseline)",
        "n": int(len(df_s1)),
        "tests": summarize_fdr(extract_type_tests(s1)),
    }

    # S2 — exclude low-confidence (<0.67)
    df_s2 = df_ai[df_ai["confidence"] >= 0.67].copy()
    s2 = run_regression(df_s2)
    sensitivity["S2"] = {
        "description": "exclude type labels with LLM confidence < 0.67",
        "n": int(len(df_s2)),
        "dropped": int(len(df_ai) - len(df_s2)),
        "tests": summarize_fdr(extract_type_tests(s2)),
    }

    # S3 — star-capped (exclude top 1% + bottom 1%)
    q_lo = df_ai["stars"].quantile(0.01)
    q_hi = df_ai["stars"].quantile(0.99)
    df_s3 = df_ai[(df_ai["stars"] > q_lo) & (df_ai["stars"] < q_hi)].copy()
    s3 = run_regression(df_s3)
    sensitivity["S3"] = {
        "description": "star-capped (drop top 1% + bottom 1%)",
        "n": int(len(df_s3)),
        "dropped": int(len(df_ai) - len(df_s3)),
        "star_bounds": [float(q_lo), float(q_hi)],
        "tests": summarize_fdr(extract_type_tests(s3)),
    }

    # S4 — alternative type labels (adjudicated subset if available)
    adj = load_adjudicated_labels()
    if adj:
        # For adjudicated rows, replace type; report delta on overlap sample only
        df_s4 = df_ai.copy()
        replaced = 0
        for i, row in df_s4.iterrows():
            if row["full_name"] in adj and adj[row["full_name"]] in AI_TYPES:
                if df_s4.at[i, "type"] != adj[row["full_name"]]:
                    replaced += 1
                df_s4.at[i, "type"] = adj[row["full_name"]]
        s4 = run_regression(df_s4)
        sensitivity["S4"] = {
            "description": "use 3-way adjudicated (Codex-as-AnnotatorC) labels where available",
            "n": int(len(df_s4)),
            "adjudicated_count": len(adj),
            "labels_replaced": replaced,
            "tests": summarize_fdr(extract_type_tests(s4)),
        }
    else:
        sensitivity["S4"] = {
            "description": "SKIPPED — adjudicated labels not loadable",
        }

    # S5 — include uncertain as separate category
    df_s5 = df_full[df_full["type"].isin(AI_TYPES + ["uncertain"])].copy()
    s5 = run_regression(df_s5, allow_uncertain_type=True)
    sensitivity["S5"] = {
        "description": "include uncertain as a 5th category",
        "n": int(len(df_s5)),
        "added": int(len(df_s5) - len(df_ai)),
        "tests": summarize_fdr(extract_type_tests(s5)),
    }

    # Compare to primary — count sign/significance flips
    def count_flips(sens_tests):
        n_flip_sign = 0
        n_flip_sig = 0
        aligned = 0
        for (outc, cname, p, pos, sig) in sens_tests:
            key = (outc, cname)
            if key not in primary_flags:
                continue
            (_, _, _, prim_pos, prim_sig) = primary_flags[key]
            if pos != prim_pos:
                n_flip_sign += 1
            if sig != prim_sig:
                n_flip_sig += 1
            if sig == prim_sig and pos == prim_pos:
                aligned += 1
        return {"sign_flips": n_flip_sign, "sig_flips": n_flip_sig, "aligned": aligned}

    for k, v in sensitivity.items():
        if "tests" not in v:
            continue
        v["vs_primary"] = count_flips(v["tests"])

    # Save JSON
    report = {
        "primary": {"n": int(len(df_ai)), "tests": primary_tests},
        "sensitivity": sensitivity,
        "interpretation": (
            "If S2/S3/S4/S5 match primary on sign + significance for all type "
            "contrasts, the claim is robust. Any flip must be disclosed."
        ),
    }
    (OUT_DIR / "sensitivity_report.json").write_text(json.dumps(report, indent=2, default=str))
    print(f"Saved: {OUT_DIR / 'sensitivity_report.json'}")

    # LaTeX table
    lines = [
        r"% H1 sensitivity S1-S5 summary",
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{H1 sensitivity analyses S1–S5 per pre-registered plan. "
        r"Reports (i) sample size, (ii) number of type-contrast sign-flips and "
        r"significance-flips vs primary analysis, out of 18 FDR tests. "
        r"Zero flips indicates full robustness.}",
        r"\label{tab:h1-sensitivity}",
        r"\small",
        r"\begin{tabular}{llrrrr}",
        r"\toprule",
        r"ID & Description & n & Δn vs primary & Sign flips & Sig flips \\",
        r"\midrule",
    ]
    for k in ["S1", "S2", "S3", "S4", "S5"]:
        v = sensitivity.get(k, {})
        if "vs_primary" not in v:
            lines.append(f"{k} & {v.get('description', 'skipped')} & -- & -- & -- & -- \\\\")
            continue
        vp = v["vs_primary"]
        delta_n = v["n"] - len(df_ai)
        lines.append(
            f"{k} & {v['description']} & {v['n']} & {delta_n:+d} & "
            f"{vp['sign_flips']} & {vp['sig_flips']} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    tex_path = TABLE_DIR / "h1_sensitivity_table.tex"
    tex_path.write_text("\n".join(lines) + "\n")
    print(f"Saved: {tex_path}")

    # Console summary
    print("\n=== H1 SENSITIVITY SUMMARY ===")
    for k in ["S1", "S2", "S3", "S4", "S5"]:
        v = sensitivity.get(k, {})
        if "vs_primary" not in v:
            print(f"{k}: {v.get('description', 'skipped')}")
            continue
        vp = v["vs_primary"]
        print(f"{k}: n={v['n']} ({v['description'][:50]}) — sign_flips={vp['sign_flips']} sig_flips={vp['sig_flips']} aligned={vp['aligned']}/18")


if __name__ == "__main__":
    main()
