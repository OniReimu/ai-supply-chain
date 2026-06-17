"""Run caps sensitivity analysis on a fixed Tier-B 100-repo sample.

Design:
  - Sample 100 repositories from Tier-B (deterministic seed)
  - Recollect each repo in three modes:
      cap12 : max-source-files=12, max-hf-items=3
      cap50 : max-source-files=50, max-hf-items=50
      nocap : full-scan + full-hf-enrichment
  - Aggregate metrics and emit:
      data/caps_sensitivity/<mode>/summary.json
      data/caps_sensitivity/caps_sensitivity_summary.csv
      tables/caps_sensitivity_table.tex
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import statistics
import subprocess
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
DATA_DIR = PROJECT_DIR / "data"
TABLE_DIR = PROJECT_DIR / "paper" / "tables"
CAPS_DIR = DATA_DIR / "caps_sensitivity"
TIER_B_METRICS = DATA_DIR / "tier_b" / "derived_round12_full" / "repo_metrics.jsonl"
SAMPLE_TXT = CAPS_DIR / "sample_repos_100.txt"
SAMPLE_JSON = CAPS_DIR / "sample_manifest.json"
SUMMARY_CSV = CAPS_DIR / "caps_sensitivity_summary.csv"
LATEX_TABLE = TABLE_DIR / "caps_sensitivity_table.tex"

CRAWLER_SCRIPT = PROJECT_DIR / "crawler" / "github_hf_crawler.py"
AGG_SCRIPT = PROJECT_DIR / "crawler" / "aggregate_repo_metrics.py"

MODES: dict[str, dict[str, object]] = {
    "cap12": {
        "label": "Cap=12/3",
        "collect_args": ["--max-source-files", "12", "--max-hf-items", "3"],
    },
    "cap25": {
        # 2026-04-22 H2 elevation: 5-point non-plateau trajectory (Cap 12 -> 25 -> 50 -> 100 -> no-cap)
        "label": "Cap=25/10",
        "collect_args": ["--max-source-files", "25", "--max-hf-items", "10"],
    },
    "cap50": {
        "label": "Cap=50/50",
        "collect_args": ["--max-source-files", "50", "--max-hf-items", "50"],
    },
    "cap100": {
        "label": "Cap=100/100",
        "collect_args": ["--max-source-files", "100", "--max-hf-items", "100"],
    },
    "nocap": {
        "label": "No cap",
        "collect_args": ["--full-scan", "--full-hf-enrichment"],
    },
}
# Order for trajectory plots and CSV output
MODE_ORDER = ["cap12", "cap25", "cap50", "cap100", "nocap"]


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def load_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def bootstrap_ci(values: list[float], *, seed: int, rounds: int = 2000, alpha: float = 0.05) -> tuple[float, float]:
    if not values:
        return (0.0, 0.0)
    rng = random.Random(seed)
    n = len(values)
    means: list[float] = []
    for _ in range(rounds):
        sample = [values[rng.randrange(n)] for _ in range(n)]
        means.append(statistics.mean(sample))
    means.sort()
    lo_idx = int((alpha / 2) * rounds)
    hi_idx = int((1 - alpha / 2) * rounds) - 1
    lo_idx = max(0, min(rounds - 1, lo_idx))
    hi_idx = max(0, min(rounds - 1, hi_idx))
    return (means[lo_idx], means[hi_idx])


def load_or_create_sample(sample_size: int, seed: int) -> list[str]:
    ensure_dir(CAPS_DIR)
    if SAMPLE_TXT.exists():
        repos = [line.strip() for line in SAMPLE_TXT.read_text(encoding="utf-8").splitlines() if line.strip()]
        if len(repos) == sample_size:
            return repos
    rows = load_jsonl(TIER_B_METRICS)
    repos = sorted({row["full_name"] for row in rows if row.get("full_name")})
    if len(repos) < sample_size:
        raise RuntimeError(f"Tier-B has only {len(repos)} repos, cannot sample {sample_size}")
    rng = random.Random(seed)
    sampled = sorted(rng.sample(repos, sample_size))
    SAMPLE_TXT.write_text("\n".join(sampled) + "\n", encoding="utf-8")
    write_json(
        SAMPLE_JSON,
        {
            "sample_size": sample_size,
            "seed": seed,
            "source_metrics": str(TIER_B_METRICS),
            "repos": sampled,
        },
    )
    return sampled


def run_cmd(cmd: list[str], cwd: Path) -> None:
    proc = subprocess.run(cmd, cwd=cwd, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}")


def run_collect_for_mode(mode: str, repos_file: Path, repo_timeout_seconds: int) -> tuple[Path, Path]:
    if mode not in MODES:
        raise RuntimeError(f"Unknown mode: {mode}")
    mode_dir = CAPS_DIR / mode
    raw_dir = mode_dir / "raw"
    derived_dir = mode_dir / "derived"
    ensure_dir(raw_dir)
    ensure_dir(derived_dir)

    collect_args = list(MODES[mode]["collect_args"])  # type: ignore[index]
    collect_cmd = [
        "python3",
        str(CRAWLER_SCRIPT),
        "collect-batch",
        "--repos-file",
        str(repos_file),
        "--output-dir",
        str(raw_dir),
        "--continue-on-error",
        "--repo-timeout-seconds",
        str(repo_timeout_seconds),
        "--skip-existing",
        "--firecrawl-backend",
        "off",
    ] + collect_args
    print(f"\n=== Collect mode={mode} ===")
    run_cmd(collect_cmd, cwd=PROJECT_DIR.parent)

    agg_cmd = [
        "python3",
        str(AGG_SCRIPT),
        "--input-dir",
        str(raw_dir),
        "--output-dir",
        str(derived_dir),
    ]
    print(f"=== Aggregate mode={mode} ===")
    run_cmd(agg_cmd, cwd=PROJECT_DIR.parent)
    return raw_dir, derived_dir


def summarize_mode(mode: str, derived_dir: Path, seed: int) -> dict:
    rows = load_jsonl(derived_dir / "repo_metrics.jsonl")
    n = len(rows)
    deltas = [float(row.get("package_only_vs_artifact_aware_delta") or 0.0) for row in rows]
    betas = [1.0 if bool(row.get("package_only_behavioral_blind_spot")) else 0.0 for row in rows]
    services = [1.0 if bool(row.get("uses_services")) else 0.0 for row in rows]
    runtimes = [1.0 if bool(row.get("uses_runtime")) else 0.0 for row in rows]
    models = [1.0 if bool(row.get("uses_models")) else 0.0 for row in rows]
    datasets = [1.0 if bool(row.get("uses_datasets")) else 0.0 for row in rows]

    mean_delta = statistics.mean(deltas) if deltas else 0.0
    beta_rate = statistics.mean(betas) if betas else 0.0
    service_rate = statistics.mean(services) if services else 0.0
    runtime_rate = statistics.mean(runtimes) if runtimes else 0.0
    model_rate = statistics.mean(models) if models else 0.0
    dataset_rate = statistics.mean(datasets) if datasets else 0.0
    delta_ci = bootstrap_ci(deltas, seed=seed + hash(mode) % 100000)
    beta_ci = bootstrap_ci(betas, seed=seed + 17 + hash(mode) % 100000)

    summary = {
        "mode": mode,
        "mode_label": MODES[mode]["label"],
        "repo_count": n,
        "mean_delta_pkg": mean_delta,
        "mean_delta_pkg_ci95": [delta_ci[0], delta_ci[1]],
        "beta_rate": beta_rate,
        "beta_rate_ci95": [beta_ci[0], beta_ci[1]],
        "service_rate": service_rate,
        "runtime_rate": runtime_rate,
        "model_rate": model_rate,
        "dataset_rate": dataset_rate,
        "delta_pkg_gt_zero_rate": statistics.mean([1.0 if d > 0 else 0.0 for d in deltas]) if deltas else 0.0,
    }
    write_json(CAPS_DIR / mode / "summary.json", summary)
    return summary


def write_summary_csv(rows: list[dict]) -> None:
    ensure_dir(CAPS_DIR)
    with SUMMARY_CSV.open("w", newline="", encoding="utf-8") as handle:
        fieldnames = [
            "mode",
            "mode_label",
            "repo_count",
            "mean_delta_pkg",
            "mean_delta_pkg_ci95_lo",
            "mean_delta_pkg_ci95_hi",
            "beta_rate",
            "beta_rate_ci95_lo",
            "beta_rate_ci95_hi",
            "service_rate",
            "runtime_rate",
            "model_rate",
            "dataset_rate",
            "delta_pkg_gt_zero_rate",
        ]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    "mode": row["mode"],
                    "mode_label": row["mode_label"],
                    "repo_count": row["repo_count"],
                    "mean_delta_pkg": f"{row['mean_delta_pkg']:.4f}",
                    "mean_delta_pkg_ci95_lo": f"{row['mean_delta_pkg_ci95'][0]:.4f}",
                    "mean_delta_pkg_ci95_hi": f"{row['mean_delta_pkg_ci95'][1]:.4f}",
                    "beta_rate": f"{row['beta_rate']:.4f}",
                    "beta_rate_ci95_lo": f"{row['beta_rate_ci95'][0]:.4f}",
                    "beta_rate_ci95_hi": f"{row['beta_rate_ci95'][1]:.4f}",
                    "service_rate": f"{row['service_rate']:.4f}",
                    "runtime_rate": f"{row['runtime_rate']:.4f}",
                    "model_rate": f"{row['model_rate']:.4f}",
                    "dataset_rate": f"{row['dataset_rate']:.4f}",
                    "delta_pkg_gt_zero_rate": f"{row['delta_pkg_gt_zero_rate']:.4f}",
                }
            )


def write_latex_table(rows: list[dict]) -> None:
    ensure_dir(TABLE_DIR)
    ordered = {row["mode"]: row for row in rows}
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Caps sensitivity on a fixed 100-repository Tier-B sample (paired across modes). "
        r"Each row uses the same repository set under different extraction caps.}",
        r"\label{tab:caps-sensitivity}",
        r"\scriptsize",
        r"\begin{tabular}{lrrrr}",
        r"\toprule",
        r"Mode & Repos & Mean $\Delta_{\text{pkg}}$$\uparrow$ & $\beta$ rate$\uparrow$ & Service rate$\uparrow$ \\",
        r"\midrule",
    ]
    for mode in MODE_ORDER:
        if mode not in ordered:
            continue
        row = ordered[mode]
        lines.append(
            f"{row['mode_label']} & {row['repo_count']} & "
            f"{row['mean_delta_pkg']:.3f} [{row['mean_delta_pkg_ci95'][0]:.3f}, {row['mean_delta_pkg_ci95'][1]:.3f}] & "
            f"{row['beta_rate']:.3f} [{row['beta_rate_ci95'][0]:.3f}, {row['beta_rate_ci95'][1]:.3f}] & "
            f"{row['service_rate']:.3f} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    LATEX_TABLE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Caps sensitivity runner")
    parser.add_argument("--sample-size", type=int, default=100)
    parser.add_argument("--seed", type=int, default=20260324)
    parser.add_argument(
        "--mode",
        choices=list(MODES.keys()) + ["all"],
        default="all",
        help="Which mode to execute; `all` runs every mode in MODE_ORDER.",
    )
    parser.add_argument("--repo-timeout-seconds", type=int, default=240)
    parser.add_argument("--prepare-only", action="store_true", help="Only prepare and write sample list")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    sampled = load_or_create_sample(sample_size=args.sample_size, seed=args.seed)
    print(f"Fixed sample prepared: {len(sampled)} repos -> {SAMPLE_TXT}")
    if args.prepare_only:
        return

    modes = list(MODE_ORDER) if args.mode == "all" else [args.mode]
    summaries: list[dict] = []
    for mode in modes:
        _, derived_dir = run_collect_for_mode(
            mode=mode,
            repos_file=SAMPLE_TXT,
            repo_timeout_seconds=args.repo_timeout_seconds,
        )
        summaries.append(summarize_mode(mode, derived_dir, seed=args.seed))

    # Merge partial run with existing per-mode summary.json to keep CSV/table complete.
    by_mode = {row["mode"]: row for row in summaries}
    for mode in MODE_ORDER:
        if mode in by_mode:
            continue
        path = CAPS_DIR / mode / "summary.json"
        if path.exists():
            by_mode[mode] = json.loads(path.read_text(encoding="utf-8"))
    summaries = [by_mode[m] for m in MODE_ORDER if m in by_mode]

    write_summary_csv(summaries)
    if len(summaries) >= 3:
        write_latex_table(summaries)
    print(f"Summary CSV: {SUMMARY_CSV}")
    if LATEX_TABLE.exists():
        print(f"LaTeX table: {LATEX_TABLE}")


if __name__ == "__main__":
    main()
