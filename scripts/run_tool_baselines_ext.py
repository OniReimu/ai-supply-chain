from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
DATA_DIR = PROJECT_DIR / "data"
TABLE_DIR = PROJECT_DIR / "paper" / "tables"

BASELINE_DIR = DATA_DIR / "tool_baseline_30"
EXT_DIR = DATA_DIR / "tool_baseline_30_ext"
REPOS_DIR = BASELINE_DIR / "repos"

SAMPLE_CSV = BASELINE_DIR / "sample_repos_30.csv"
BASELINE_SUMMARY_JSON = BASELINE_DIR / "tool_coverage_summary.json"

CDXGEN_RESULTS_JSONL = EXT_DIR / "cdxgen_results.jsonl"
TRIVY_RESULTS_JSONL = EXT_DIR / "trivy_results.jsonl"
EXT_SUMMARY_JSON = EXT_DIR / "tool_coverage_summary_ext.json"
EXT_TABLE_TEX = TABLE_DIR / "tool_baseline_table.tex"

TRIVY_BIN = PROJECT_DIR / "bin" / "trivy"
CDXGEN_CMD = ["npx", "-y", "@cyclonedx/cdxgen"]

ARTIFACT_CLASSES = [
    "package",
    "model",
    "dataset",
    "service",
    "runtime",
    "workflow",
    "evaluation",
]

TOOLS = ["pip_audit", "syft", "cdxgen", "trivy"]


@dataclass
class RepoRow:
    full_name: str
    stratum: str
    clone_dir: Path


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def load_sample() -> list[RepoRow]:
    out: list[RepoRow] = []
    with SAMPLE_CSV.open("r", newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            out.append(
                RepoRow(
                    full_name=row["full_name"],
                    stratum=row["stratum"],
                    clone_dir=Path(row["clone_dir"]),
                )
            )
    out.sort(key=lambda r: (r.stratum, r.full_name))
    return out


def load_baseline_summary() -> tuple[dict, dict[str, dict]]:
    baseline = read_json(BASELINE_SUMMARY_JSON)
    by_repo = {row["full_name"]: row for row in baseline["per_repo"]}
    return baseline, by_repo


def run_cmd(cmd: list[str], cwd: Path, timeout_seconds: int, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        env=env,
    )
    return int(proc.returncode), (proc.stdout or ""), (proc.stderr or "")


def detect_cdxgen(payload: dict) -> dict[str, bool]:
    components = payload.get("components") or []
    has_package = len(components) > 0
    return {
        "package": has_package,
        "model": False,
        "dataset": False,
        "service": False,
        "runtime": False,
        "workflow": False,
        "evaluation": False,
    }


def detect_trivy(payload: dict) -> dict[str, bool]:
    results = payload.get("Results") or []
    has_package = False
    has_runtime = False
    has_workflow = False
    for row in results:
        klass = str(row.get("Class") or "").lower()
        row_type = str(row.get("Type") or "").lower()
        target = str(row.get("Target") or "").lower()
        combined = f"{row_type} {target}"
        if klass == "lang-pkgs":
            has_package = True
        if "dockerfile" in combined:
            has_runtime = True
        if ".github/workflows" in target or "github-action" in combined:
            has_workflow = True
    return {
        "package": has_package,
        "model": False,
        "dataset": False,
        "service": False,
        "runtime": has_runtime,
        "workflow": has_workflow,
        "evaluation": False,
    }


def run_cdxgen(repo: RepoRow, timeout_seconds: int, resume_rows: dict[str, dict]) -> dict:
    cached = resume_rows.get(repo.full_name)
    if cached:
        return cached

    out_dir = EXT_DIR / "cdxgen_json"
    ensure_dir(out_dir)
    out_file = out_dir / f"{repo.full_name.replace('/', '__')}.json"
    cmd = [*CDXGEN_CMD, "-t", "python", "-o", str(out_file), str(repo.clone_dir)]
    try:
        rc, stdout, stderr = run_cmd(cmd, cwd=PROJECT_DIR, timeout_seconds=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        return {
            "full_name": repo.full_name,
            "stratum": repo.stratum,
            "status": "error",
            "returncode": None,
            "error_kind": "timeout",
            "component_count": 0,
            "component_type_counts": {},
            "detected": {klass: False for klass in ARTIFACT_CLASSES},
            "stdout_tail": (exc.stdout or "")[-1200:] if isinstance(exc.stdout, str) else "",
            "stderr_tail": (exc.stderr or "")[-1200:] if isinstance(exc.stderr, str) else "",
        }

    row = {
        "full_name": repo.full_name,
        "stratum": repo.stratum,
        "status": "ok" if rc == 0 else "error",
        "returncode": rc,
        "error_kind": None,
        "component_count": 0,
        "component_type_counts": {},
        "detected": {klass: False for klass in ARTIFACT_CLASSES},
        "stdout_tail": stdout[-1200:],
        "stderr_tail": stderr[-1200:],
    }
    if rc != 0:
        row["error_kind"] = "cdxgen_nonzero_exit"
        return row
    if not out_file.exists():
        row["status"] = "error"
        row["error_kind"] = "missing_output"
        return row

    try:
        payload = read_json(out_file)
    except Exception:
        row["status"] = "error"
        row["error_kind"] = "json_parse_error"
        return row

    components = payload.get("components") or []
    row["component_count"] = len(components)
    row["component_type_counts"] = dict(Counter(str(c.get("type") or "") for c in components))
    row["detected"] = detect_cdxgen(payload)
    return row


def run_trivy(repo: RepoRow, timeout_seconds: int, resume_rows: dict[str, dict]) -> dict:
    cached = resume_rows.get(repo.full_name)
    if cached:
        return cached

    out_dir = EXT_DIR / "trivy_json"
    ensure_dir(out_dir)
    out_file = out_dir / f"{repo.full_name.replace('/', '__')}.json"
    cmd = [
        str(TRIVY_BIN),
        "fs",
        "--format",
        "json",
        "--scanners",
        "vuln,misconfig",
        "--db-repository",
        "ghcr.io/aquasecurity/trivy-db:2",
        "--skip-check-update",
        "--quiet",
        "-o",
        str(out_file),
        str(repo.clone_dir),
    ]
    env = {
        **os.environ,
        "TRIVY_CACHE_DIR": str(EXT_DIR / "trivy_cache"),
        "TRIVY_CHECK_FOR_APP_UPDATE": "false",
    }
    try:
        rc, stdout, stderr = run_cmd(cmd, cwd=PROJECT_DIR, timeout_seconds=timeout_seconds, env=env)
    except subprocess.TimeoutExpired as exc:
        return {
            "full_name": repo.full_name,
            "stratum": repo.stratum,
            "status": "error",
            "returncode": None,
            "error_kind": "timeout",
            "result_count": 0,
            "class_counts": {},
            "type_counts": {},
            "detected": {klass: False for klass in ARTIFACT_CLASSES},
            "stdout_tail": (exc.stdout or "")[-1200:] if isinstance(exc.stdout, str) else "",
            "stderr_tail": (exc.stderr or "")[-1200:] if isinstance(exc.stderr, str) else "",
        }

    row = {
        "full_name": repo.full_name,
        "stratum": repo.stratum,
        "status": "ok" if rc == 0 else "error",
        "returncode": rc,
        "error_kind": None,
        "result_count": 0,
        "class_counts": {},
        "type_counts": {},
        "detected": {klass: False for klass in ARTIFACT_CLASSES},
        "stdout_tail": stdout[-1200:],
        "stderr_tail": stderr[-1200:],
    }
    if rc != 0:
        row["error_kind"] = "trivy_nonzero_exit"
        return row
    if not out_file.exists():
        row["status"] = "error"
        row["error_kind"] = "missing_output"
        return row

    try:
        payload = read_json(out_file)
    except Exception:
        row["status"] = "error"
        row["error_kind"] = "json_parse_error"
        return row

    results = payload.get("Results") or []
    row["result_count"] = len(results)
    row["class_counts"] = dict(Counter(str(r.get("Class") or "") for r in results))
    row["type_counts"] = dict(Counter(str(r.get("Type") or "") for r in results))
    row["detected"] = detect_trivy(payload)
    return row


def load_existing_jsonl(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    rows: dict[str, dict] = {}
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            rows[obj["full_name"]] = obj
    return rows


def summarize(
    sample: list[RepoRow],
    baseline_summary: dict,
    baseline_per_repo: dict[str, dict],
    cdxgen_rows: dict[str, dict],
    trivy_rows: dict[str, dict],
) -> dict:
    per_repo: list[dict] = []
    for repo in sample:
        base = baseline_per_repo[repo.full_name]
        cdx = cdxgen_rows[repo.full_name]
        tri = trivy_rows[repo.full_name]
        per_repo.append(
            {
                "full_name": repo.full_name,
                "stratum": repo.stratum,
                "ground_truth": base["ground_truth"],
                "pip_audit_detected": base["pip_audit_detected"],
                "syft_detected": base["syft_detected"],
                "cdxgen_detected": cdx["detected"],
                "trivy_detected": tri["detected"],
            }
        )

    summary = {
        "sample_size": len(sample),
        "tool_run_success_count": {
            "pip_audit": int(baseline_summary.get("pip_audit_run_success_count") or 0),
            "syft": int(baseline_summary.get("syft_run_success_count") or 0),
            "cdxgen": sum(1 for r in sample if cdxgen_rows[r.full_name]["status"] == "ok"),
            "trivy": sum(1 for r in sample if trivy_rows[r.full_name]["status"] == "ok"),
        },
        "tool_nonzero_or_error_count": {
            "cdxgen": sum(1 for r in sample if cdxgen_rows[r.full_name]["status"] != "ok"),
            "trivy": sum(1 for r in sample if trivy_rows[r.full_name]["status"] != "ok"),
        },
        "class_summary": {},
        "per_repo": per_repo,
    }
    for klass in ARTIFACT_CLASSES:
        gt_count = sum(1 for row in per_repo if row["ground_truth"][klass])
        summary["class_summary"][klass] = {"ground_truth_repos": gt_count}
        for tool in TOOLS:
            tool_key = f"{tool}_detected"
            det_count = sum(1 for row in per_repo if row[tool_key][klass])
            tp_count = sum(1 for row in per_repo if row["ground_truth"][klass] and row[tool_key][klass])
            recall = 0.0 if gt_count == 0 else tp_count / gt_count
            summary["class_summary"][klass][f"{tool}_detected_repos"] = det_count
            summary["class_summary"][klass][f"{tool}_tp_repos"] = tp_count
            summary["class_summary"][klass][f"{tool}_recall"] = recall
    return summary


def generate_table(summary: dict) -> None:
    success = summary["tool_run_success_count"]
    lines = [
        r"\begin{table*}[t]",
        r"\centering",
        (
            "\\caption{Extended real-tool baseline coverage on the same fixed 30-repository stratified sample "
            "(5 per stratum). Ground truth is the artifact-aware extractor. "
            f"\\texttt{{pip-audit}} run success {success['pip_audit']}/30 (offline pinned dry-run), "
            f"\\texttt{{syft}} {success['syft']}/30, \\texttt{{cdxgen}} {success['cdxgen']}/30, "
            f"and \\texttt{{trivy}} {success['trivy']}/30 (vulnerability + misconfiguration mode). "
            "Recall is computed as true-positive repositories divided by ground-truth repositories.}"
        ),
        r"\label{tab:tool-baseline-coverage}",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{3.6pt}",
        r"\resizebox{\textwidth}{!}{%",
        r"\begin{tabular}{lrrrrrrrrrrp{4.3cm}}",
        r"\toprule",
        (
            r"Artifact class & Ground truth$\uparrow$ & pip-audit$\uparrow$ & pip-r$\uparrow$ & "
            r"syft$\uparrow$ & syft-r$\uparrow$ & cdxgen$\uparrow$ & cdxgen-r$\uparrow$ & "
            r"trivy$\uparrow$ & trivy-r$\uparrow$ & Gap note \\"
        ),
        r"\midrule",
    ]
    notes = {
        "package": "Package tools recover only manifest/lock-level package evidence.",
        "model": "No baseline tool resolves model IDs from hub/API calls.",
        "dataset": "No baseline tool resolves dataset IDs or role semantics.",
        "service": "No baseline tool resolves provider bindings beyond package names.",
        "runtime": "Trivy recovers Dockerfile-level runtime hints only (1 FP in sample).",
        "workflow": "syft recovers CI/workflow files; the other tools do not.",
        "evaluation": "No baseline tool recovers card/evaluation linkage artifacts.",
    }
    for klass in ARTIFACT_CLASSES:
        row = summary["class_summary"][klass]
        lines.append(
            f"{klass.capitalize()} & {row['ground_truth_repos']} & "
            f"{row['pip_audit_detected_repos']} & {row['pip_audit_recall']:.3f} & "
            f"{row['syft_detected_repos']} & {row['syft_recall']:.3f} & "
            f"{row['cdxgen_detected_repos']} & {row['cdxgen_recall']:.3f} & "
            f"{row['trivy_detected_repos']} & {row['trivy_recall']:.3f} & "
            f"{notes[klass]} \\\\"
        )
    lines.extend(
        [
            r"\bottomrule",
            r"\end{tabular}%",
            r"}",
            r"\end{table*}",
        ]
    )
    ensure_dir(TABLE_DIR)
    EXT_TABLE_TEX.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run extended tool baselines (cdxgen + trivy) on fixed sample-30.")
    parser.add_argument("--timeout-cdxgen", type=int, default=420, help="Per-repository timeout for cdxgen.")
    parser.add_argument("--timeout-trivy", type=int, default=420, help="Per-repository timeout for trivy.")
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Reuse existing rows in data/tool_baseline_30_ext/*.jsonl where possible.",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    ensure_dir(EXT_DIR)
    if not TRIVY_BIN.exists():
        raise RuntimeError(f"trivy binary not found: {TRIVY_BIN}")

    sample = load_sample()
    baseline_summary, baseline_per_repo = load_baseline_summary()

    cdxgen_existing = load_existing_jsonl(CDXGEN_RESULTS_JSONL) if args.resume else {}
    trivy_existing = load_existing_jsonl(TRIVY_RESULTS_JSONL) if args.resume else {}

    cdxgen_rows: dict[str, dict] = {}
    trivy_rows: dict[str, dict] = {}

    for idx, repo in enumerate(sample, start=1):
        print(f"[{idx:02d}/{len(sample)}] cdxgen {repo.full_name}", flush=True)
        cdxgen_rows[repo.full_name] = run_cdxgen(repo, args.timeout_cdxgen, cdxgen_existing)
        print(f"[{idx:02d}/{len(sample)}] trivy  {repo.full_name}", flush=True)
        trivy_rows[repo.full_name] = run_trivy(repo, args.timeout_trivy, trivy_existing)

    cdxgen_out = [cdxgen_rows[r.full_name] for r in sample]
    trivy_out = [trivy_rows[r.full_name] for r in sample]
    write_jsonl(CDXGEN_RESULTS_JSONL, cdxgen_out)
    write_jsonl(TRIVY_RESULTS_JSONL, trivy_out)

    summary = summarize(sample, baseline_summary, baseline_per_repo, cdxgen_rows, trivy_rows)
    write_json(EXT_SUMMARY_JSON, summary)
    generate_table(summary)

    print("Extended baseline complete.")
    print(f"- Summary: {EXT_SUMMARY_JSON}")
    print(f"- Table:   {EXT_TABLE_TEX}")


if __name__ == "__main__":
    main()
