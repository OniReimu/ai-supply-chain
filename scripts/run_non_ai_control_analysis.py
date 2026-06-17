from __future__ import annotations

import json
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
DATA_DIR = PROJECT_DIR / "data"
TABLE_DIR = PROJECT_DIR / "paper" / "tables"

NON_AI_METRICS = DATA_DIR / "non_ai_control" / "manual30" / "derived" / "repo_metrics.jsonl"
AI_TIER_B_METRICS = DATA_DIR / "tier_b" / "derived_round12_full" / "repo_metrics.jsonl"

SUMMARY_OUT = DATA_DIR / "non_ai_control" / "manual30" / "non_ai_control_summary.json"
TABLE_OUT = TABLE_DIR / "non_ai_control_table.tex"


def read_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def compute_metrics(rows: list[dict]) -> dict:
    n = len(rows)
    if n == 0:
        raise RuntimeError("empty dataset")

    delta = [int(r.get("package_only_vs_artifact_aware_delta") or 0) for r in rows]
    blind = [1 if x > 0 else 0 for x in delta]
    beta = [1 if r.get("package_only_behavioral_blind_spot") else 0 for r in rows]

    return {
        "n": n,
        "mean_delta": sum(delta) / n,
        "blind_rate": sum(blind) / n,
        "beta_rate": sum(beta) / n,
        "uses_models_rate": sum(1 for r in rows if r.get("uses_models")) / n,
        "uses_datasets_rate": sum(1 for r in rows if r.get("uses_datasets")) / n,
        "uses_services_rate": sum(1 for r in rows if r.get("uses_services")) / n,
        "uses_runtime_rate": sum(1 for r in rows if r.get("uses_runtime")) / n,
        "uses_workflows_rate": sum(1 for r in rows if r.get("uses_workflows")) / n,
        "mean_pkg_deps": sum(int(r.get("package_dependency_count") or 0) for r in rows) / n,
    }


def fmt_pct(value: float) -> str:
    return f"{100.0 * value:.1f}\\%"


def fmt_float(value: float) -> str:
    return f"{value:.3f}"


def generate_table(ai: dict, non_ai: dict) -> None:
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{AI vs. non-AI control comparison under the same artifact-aware extraction schema.}",
        r"\label{tab:non-ai-control}",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{4pt}",
        r"\begin{tabular}{lcc}",
        r"\toprule",
        r"Metric & AI Tier~B ($n=1000$) & Non-AI control ($n=30$) \\",
        r"\midrule",
        f"Mean $\\Delta_{{\\text{{pkg}}}}$ & {fmt_float(ai['mean_delta'])} & {fmt_float(non_ai['mean_delta'])} \\\\",
        f"Blind-spot rate ($\\Delta_{{\\text{{pkg}}}}>0$) & {fmt_pct(ai['blind_rate'])} & {fmt_pct(non_ai['blind_rate'])} \\\\",
        f"Behavioral blind-spot rate ($\\beta=1$) & {fmt_pct(ai['beta_rate'])} & {fmt_pct(non_ai['beta_rate'])} \\\\",
        f"Model-bearing repositories & {fmt_pct(ai['uses_models_rate'])} & {fmt_pct(non_ai['uses_models_rate'])} \\\\",
        f"Dataset-bearing repositories & {fmt_pct(ai['uses_datasets_rate'])} & {fmt_pct(non_ai['uses_datasets_rate'])} \\\\",
        f"Service-bearing repositories & {fmt_pct(ai['uses_services_rate'])} & {fmt_pct(non_ai['uses_services_rate'])} \\\\",
        f"Runtime-bearing repositories & {fmt_pct(ai['uses_runtime_rate'])} & {fmt_pct(non_ai['uses_runtime_rate'])} \\\\",
        f"Workflow-bearing repositories & {fmt_pct(ai['uses_workflows_rate'])} & {fmt_pct(non_ai['uses_workflows_rate'])} \\\\",
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ]
    TABLE_OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    non_ai_rows = read_jsonl(NON_AI_METRICS)
    ai_rows = read_jsonl(AI_TIER_B_METRICS)

    non_ai = compute_metrics(non_ai_rows)
    ai = compute_metrics(ai_rows)

    out = {
        "ai_tier_b": ai,
        "non_ai_control_manual30": non_ai,
        "notes": {
            "ai_source": str(AI_TIER_B_METRICS),
            "non_ai_source": str(NON_AI_METRICS),
            "schema": "same aggregate_repo_metrics output schema",
        },
    }
    SUMMARY_OUT.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    generate_table(ai, non_ai)

    print(f"Wrote summary: {SUMMARY_OUT}")
    print(f"Wrote table:   {TABLE_OUT}")
    print("Key comparison:")
    print(f"- mean_delta: AI={ai['mean_delta']:.3f}, non-AI={non_ai['mean_delta']:.3f}")
    print(f"- beta_rate: AI={ai['beta_rate']:.3f}, non-AI={non_ai['beta_rate']:.3f}")


if __name__ == "__main__":
    main()
