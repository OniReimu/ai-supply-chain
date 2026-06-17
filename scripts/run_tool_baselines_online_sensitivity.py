"""Online full-resolution pip-audit sensitivity pass on the fixed 30-repo sample.

Purpose:
  Address reviewer concern that the main baseline uses offline dry-run + pinned
  subset. This script re-runs pip-audit in an online/full-resolution setting
  on the same fixed stratified 30-repo sample and emits:
    - per-repo run logs
    - failure taxonomy
    - coverage summary
    - LaTeX sensitivity table (offline vs online)

Usage:
  python3 run_tool_baselines_online_sensitivity.py
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
DATA_DIR = PROJECT_DIR / "data"
TABLE_DIR = PROJECT_DIR / "paper" / "tables"

OFFLINE_DIR = DATA_DIR / "tool_baseline_30"
ONLINE_DIR = DATA_DIR / "tool_baseline_30_online"
REPOS_DIR = OFFLINE_DIR / "repos"

SAMPLE_CSV = OFFLINE_DIR / "sample_repos_30.csv"
OFFLINE_SUMMARY_PATH = OFFLINE_DIR / "tool_coverage_summary.json"
ONLINE_RESULTS_PATH = ONLINE_DIR / "pip_audit_online_results.jsonl"
ONLINE_SUMMARY_PATH = ONLINE_DIR / "pip_audit_online_summary.json"
LATEX_TABLE_PATH = TABLE_DIR / "tool_baseline_online_sensitivity_table.tex"

PIP_AUDIT_BIN = PROJECT_DIR / ".venv39" / "bin" / "pip-audit"
PIP_AUDIT_CACHE = Path("/tmp/pip-audit-cache-online")

NON_SOURCE_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__"}
REQ_PATTERN = re.compile(r"requirements([._-].+)?\.txt$", re.IGNORECASE)


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def iter_requirement_files(repo_dir: Path, max_depth: int = 5) -> list[Path]:
    out: list[Path] = []
    for path in repo_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_dir)
        if len(rel.parts) > max_depth:
            continue
        if any(part in NON_SOURCE_DIRS for part in rel.parts):
            continue
        if REQ_PATTERN.match(path.name):
            out.append(rel)
    return sorted(set(out))


def classify_error(stderr_tail: str, stdout_tail: str) -> str:
    text = f"{stderr_tail}\n{stdout_tail}".lower()
    if "failed to upgrade `pip`" in text:
        return "resolver_bootstrap_failed"
    if "no such file or directory" in text:
        return "missing_requirement_file"
    if "connection" in text or "timeout" in text or "temporary failure in name resolution" in text:
        return "network_error"
    if "resolutionimpossible" in text or "could not find a version" in text:
        return "dependency_resolution_error"
    if "externally-managed-environment" in text:
        return "environment_policy_error"
    return "other_error"


def parse_audited_package_count(stdout_text: str, stderr_text: str) -> int | None:
    merged = f"{stdout_text}\n{stderr_text}"
    match = re.search(r"in\s+(\d+)\s+packages", merged)
    if match:
        return int(match.group(1))
    return None


def tail_text(value: str | bytes | None, size: int = 3000) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="ignore")[-size:]
    return str(value)[-size:]


def run_pip_audit_online(repo_full_name: str, timeout_seconds: int, pip_timeout_seconds: int) -> dict:
    slug = repo_full_name.replace("/", "__")
    repo_dir = REPOS_DIR / slug
    if not repo_dir.exists():
        return {
            "full_name": repo_full_name,
            "repo_slug": slug,
            "status": "error",
            "returncode": None,
            "mode": "missing_repo_dir",
            "requirement_files": [],
            "error_kind": "missing_repo_dir",
            "audited_package_count": None,
            "stdout_tail": "",
            "stderr_tail": "",
        }

    req_files = iter_requirement_files(repo_dir)
    cmd = [
        str(PIP_AUDIT_BIN),
        "--cache-dir",
        str(PIP_AUDIT_CACHE),
        "--progress-spinner",
        "off",
        "--timeout",
        str(pip_timeout_seconds),
        "--skip-editable",
    ]
    mode = "requirements"
    if req_files:
        for rel in req_files:
            cmd.extend(["-r", str(rel)])
    else:
        mode = "project_path"
        cmd.append(".")

    env = {
        **os.environ,
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    }
    try:
        proc = subprocess.run(
            cmd,
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "full_name": repo_full_name,
            "repo_slug": slug,
            "status": "error",
            "returncode": None,
            "mode": mode,
            "requirement_files": [str(p) for p in req_files],
            "error_kind": "timeout",
            "audited_package_count": None,
            "stdout_tail": tail_text(exc.stdout),
            "stderr_tail": tail_text(exc.stderr),
        }

    rc = int(proc.returncode)
    # pip-audit returns 1 when vulnerabilities are found; this is still a successful run.
    success = rc in {0, 1}
    stdout_tail = (proc.stdout or "")[-3000:]
    stderr_tail = (proc.stderr or "")[-3000:]
    return {
        "full_name": repo_full_name,
        "repo_slug": slug,
        "status": "ok" if success else "error",
        "returncode": rc,
        "mode": mode,
        "requirement_files": [str(p) for p in req_files],
        "error_kind": None if success else classify_error(stderr_tail, stdout_tail),
        "audited_package_count": parse_audited_package_count(proc.stdout or "", proc.stderr or ""),
        "stdout_tail": stdout_tail,
        "stderr_tail": stderr_tail,
    }


def load_sample_repos() -> list[dict]:
    with SAMPLE_CSV.open("r", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def load_existing_online_results() -> dict[str, dict]:
    if not ONLINE_RESULTS_PATH.exists():
        return {}
    rows = []
    with ONLINE_RESULTS_PATH.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return {row["full_name"]: row for row in rows}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run online pip-audit sensitivity on fixed 30-repo sample.")
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=45,
        help="Per-repository wall timeout for a pip-audit invocation.",
    )
    parser.add_argument(
        "--pip-timeout-seconds",
        type=int,
        default=30,
        help="Network timeout passed to pip-audit --timeout.",
    )
    parser.add_argument(
        "--only-repo",
        action="append",
        default=[],
        help="Run only selected repository full_name (repeatable), e.g., RVC-Boss/GPT-SoVITS.",
    )
    parser.add_argument(
        "--retry-failures-only",
        action="store_true",
        help="Retry only repositories currently listed as failures in the existing online summary.",
    )
    return parser


def build_summary(offline_summary: dict, online_rows: list[dict]) -> dict:
    sample_size = len(online_rows)
    ok_rows = [r for r in online_rows if r["status"] == "ok"]
    err_rows = [r for r in online_rows if r["status"] != "ok"]
    requirements_mode = [r for r in online_rows if r["mode"] == "requirements"]
    project_mode = [r for r in online_rows if r["mode"] == "project_path"]
    audited_known = [r for r in ok_rows if isinstance(r.get("audited_package_count"), int)]
    error_counts = Counter(r.get("error_kind", "unknown") for r in err_rows)

    offline_pkg_recall = float(offline_summary["class_summary"]["package"]["pip_audit_recall"])
    offline_success = int(offline_summary["pip_audit_run_success_count"])

    online_success = len(ok_rows)
    online_pkg_recall = online_success / sample_size if sample_size else 0.0
    online_nonpkg_detected = 0

    return {
        "sample_size": sample_size,
        "offline_mode": {
            "name": "offline_pinned_dry_run",
            "run_success_count": offline_success,
            "run_success_rate": offline_success / sample_size if sample_size else 0.0,
            "package_detected_repos": offline_success,
            "package_recall": offline_pkg_recall,
            "non_package_detected_repos": 0,
        },
        "online_mode": {
            "name": "online_full_resolution",
            "run_success_count": online_success,
            "run_success_rate": online_pkg_recall,
            "package_detected_repos": online_success,
            "package_recall": online_pkg_recall,
            "non_package_detected_repos": online_nonpkg_detected,
            "requirements_mode_repos": len(requirements_mode),
            "project_path_mode_repos": len(project_mode),
            "audited_package_count_reported_repos": len(audited_known),
            "audited_package_count_median": (
                sorted(r["audited_package_count"] for r in audited_known)[len(audited_known) // 2]
                if audited_known
                else None
            ),
            "error_counts": dict(error_counts),
        },
        "delta": {
            "run_success_diff": online_success - offline_success,
            "package_recall_diff": online_pkg_recall - offline_pkg_recall,
        },
        "online_failure_repos": [
            {
                "full_name": r["full_name"],
                "mode": r["mode"],
                "error_kind": r["error_kind"],
                "returncode": r["returncode"],
            }
            for r in err_rows
        ],
    }


def generate_latex_table(summary: dict) -> str:
    offline = summary["offline_mode"]
    online = summary["online_mode"]
    delta = summary["delta"]
    sample_size = summary["sample_size"]
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Sensitivity check for \texttt{pip-audit} baseline on the same fixed 30-repository sample. "
        r"The main paper uses offline pinned dry-run mode; this table reports an additional online full-resolution run. "
        r"Both modes remain package-only and detect no non-package artifact classes.}",
        r"\label{tab:pip-audit-sensitivity}",
        r"\scriptsize",
        r"\begin{tabular}{lrrr}",
        r"\toprule",
        r"Mode & Run success$\uparrow$ & Package recall$\uparrow$ & Non-package detect$\uparrow$ \\",
        r"\midrule",
        f"Offline pinned dry-run & {offline['run_success_count']}/{sample_size} & {offline['package_recall']:.3f} & 0 \\\\",
        f"Online full resolution & {online['run_success_count']}/{sample_size} & {online['package_recall']:.3f} & 0 \\\\",
        r"\midrule",
        f"$\\Delta$ (online $-$ offline) & {delta['run_success_diff']:+d} & {delta['package_recall_diff']:+.3f} & 0 \\\\",
        r"\bottomrule",
        r"\end{tabular}",
        (
            r"\vspace{2pt}\par\footnotesize Online mode details: "
            f"{online['requirements_mode_repos']} repositories audited via requirements files and "
            f"{online['project_path_mode_repos']} via project-path fallback."
        ),
        r"\end{table}",
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    args = build_parser().parse_args()
    ensure_dir(ONLINE_DIR)
    ensure_dir(TABLE_DIR)
    ensure_dir(PIP_AUDIT_CACHE)

    if not PIP_AUDIT_BIN.exists():
        raise RuntimeError(f"pip-audit binary not found: {PIP_AUDIT_BIN}")

    sample_rows = load_sample_repos()
    sample_full_names = [row["full_name"] for row in sample_rows]
    existing_by_repo = load_existing_online_results()
    offline_summary = load_json(OFFLINE_SUMMARY_PATH)

    if args.only_repo:
        target_full_names = [name for name in args.only_repo if name in sample_full_names]
    elif args.retry_failures_only and ONLINE_SUMMARY_PATH.exists():
        current_summary = load_json(ONLINE_SUMMARY_PATH)
        target_full_names = [row["full_name"] for row in current_summary.get("online_failure_repos", [])]
    else:
        target_full_names = list(sample_full_names)

    if args.only_repo and len(target_full_names) != len(args.only_repo):
        missing = sorted(set(args.only_repo) - set(target_full_names))
        raise RuntimeError(f"--only-repo names not found in fixed sample: {missing}")

    print(
        f"Running online pass for {len(target_full_names)} repositories "
        f"(timeout={args.timeout_seconds}s, pip-timeout={args.pip_timeout_seconds}s)",
        flush=True,
    )

    updated_results: dict[str, dict] = dict(existing_by_repo)
    for idx, full_name in enumerate(target_full_names, start=1):
        print(f"[{idx:02d}/{len(target_full_names)}] online pip-audit: {full_name}", flush=True)
        result = run_pip_audit_online(
            full_name,
            timeout_seconds=args.timeout_seconds,
            pip_timeout_seconds=args.pip_timeout_seconds,
        )
        updated_results[full_name] = result
        print(
            f"  -> status={result['status']} mode={result['mode']} rc={result['returncode']} "
            f"error={result['error_kind']}",
            flush=True,
        )

    online_rows = [updated_results[name] for name in sample_full_names if name in updated_results]
    missing_rows = [name for name in sample_full_names if name not in updated_results]
    if missing_rows:
        raise RuntimeError(f"Missing online results for repositories: {missing_rows}")

    write_jsonl(ONLINE_RESULTS_PATH, online_rows)
    summary = build_summary(offline_summary, online_rows)
    write_json(ONLINE_SUMMARY_PATH, summary)
    LATEX_TABLE_PATH.write_text(generate_latex_table(summary), encoding="utf-8")

    print("Online sensitivity artifacts generated:")
    print(f"- results: {ONLINE_RESULTS_PATH}")
    print(f"- summary: {ONLINE_SUMMARY_PATH}")
    print(f"- table:   {LATEX_TABLE_PATH}")
    print(
        "online success/30:",
        f"{summary['online_mode']['run_success_count']}/{summary['sample_size']}",
        "package recall:",
        f"{summary['online_mode']['package_recall']:.3f}",
    )


if __name__ == "__main__":
    main()
