from __future__ import annotations

import csv
import json
import os
import random
import re
import shutil
import statistics
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
DATA_DIR = PROJECT_DIR / "data"
TIER_B_DIR = DATA_DIR / "tier_b"
DERIVED_DIR = TIER_B_DIR / "derived_round12_full"

OUT_DIR = DATA_DIR / "tool_baseline_30"
REPOS_DIR = OUT_DIR / "repos"
TMP_DIR = OUT_DIR / "tmp"
TABLE_DIR = PROJECT_DIR / "paper" / "tables"

PIP_AUDIT_BIN = PROJECT_DIR / ".venv39" / "bin" / "pip-audit"
SYFT_BIN = Path("/tmp/ai_sc_bin/syft")

SEED = 20260323
QUOTA_PER_STRATUM = 5

STRATA = [
    "framework_centric",
    "training_finetuning",
    "inference_serving",
    "agent_application",
    "mlops_evaluation_orchestration",
    "service_sdk_wrapper",
]

ARTIFACT_CLASSES = [
    "package",
    "model",
    "dataset",
    "service",
    "runtime",
    "workflow",
    "evaluation",
]


@dataclass
class RepoSelection:
    full_name: str
    stratum: str
    stargazers_count: int
    pushed_at: str
    clone_dir: Path


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def read_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    with path.open() as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_repo_metrics() -> dict[str, dict]:
    rows = read_jsonl(DERIVED_DIR / "repo_metrics.jsonl")
    return {row["full_name"]: row for row in rows}


def load_candidate_meta(repo_metrics: dict[str, dict]) -> dict[str, dict]:
    by_repo: dict[str, dict] = {}
    candidate_files = [
        TIER_B_DIR / "candidates_stratified_round1.jsonl",
        TIER_B_DIR / "candidates_stratified_round2_expansion.jsonl",
    ]
    for path in candidate_files:
        for row in read_jsonl(path):
            full_name = row["full_name"]
            if full_name not in repo_metrics:
                continue
            stratum = row.get("stratum")
            if not stratum:
                source_strata = row.get("source_strata") or []
                stratum = source_strata[0] if source_strata else "unknown"
            if stratum not in STRATA:
                continue
            # Keep best-star metadata record per repository for stable metadata fields.
            existing = by_repo.get(full_name)
            if existing is None or (row.get("stargazers_count") or 0) > (existing.get("stargazers_count") or 0):
                row = dict(row)
                row["stratum"] = stratum
                by_repo[full_name] = row
    return by_repo


def repo_slug(full_name: str) -> str:
    return full_name.replace("/", "__")


def clone_repo(full_name: str, target_dir: Path) -> tuple[bool, str]:
    if target_dir.exists():
        return True, "already_exists"
    clone_url = f"https://github.com/{full_name}.git"
    cmd = ["git", "clone", "--depth", "1", clone_url, str(target_dir)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=420)
    if proc.returncode == 0:
        return True, "ok"
    if target_dir.exists():
        shutil.rmtree(target_dir, ignore_errors=True)
    err = (proc.stderr or proc.stdout or "").strip()
    return False, err[-1000:]


def select_sample_repos(repo_metrics: dict[str, dict], candidate_meta: dict[str, dict]) -> tuple[list[RepoSelection], dict]:
    ensure_dir(REPOS_DIR)
    rng = random.Random(SEED)
    per_stratum_candidates: dict[str, list[str]] = defaultdict(list)
    for full_name, meta in candidate_meta.items():
        # Ensure baseline sample repositories actually expose package dependencies in extracted data.
        if (repo_metrics[full_name].get("package_dependency_count") or 0) <= 0:
            continue
        per_stratum_candidates[meta["stratum"]].append(full_name)

    for stratum in STRATA:
        per_stratum_candidates[stratum].sort()
        rng.shuffle(per_stratum_candidates[stratum])

    selected: list[RepoSelection] = []
    selection_log: dict[str, dict] = {"seed": SEED, "quota_per_stratum": QUOTA_PER_STRATUM, "strata": {}}
    for stratum in STRATA:
        chosen: list[RepoSelection] = []
        tried = 0
        errors: list[dict] = []
        for full_name in per_stratum_candidates[stratum]:
            if len(chosen) >= QUOTA_PER_STRATUM:
                break
            tried += 1
            target_dir = REPOS_DIR / repo_slug(full_name)
            ok, note = clone_repo(full_name, target_dir)
            if not ok:
                errors.append({"full_name": full_name, "error": note})
                continue
            meta = candidate_meta[full_name]
            chosen.append(
                RepoSelection(
                    full_name=full_name,
                    stratum=stratum,
                    stargazers_count=int(meta.get("stargazers_count") or 0),
                    pushed_at=meta.get("pushed_at") or "",
                    clone_dir=target_dir,
                )
            )
        if len(chosen) != QUOTA_PER_STRATUM:
            raise RuntimeError(
                f"Unable to satisfy quota for stratum={stratum}: got {len(chosen)} / {QUOTA_PER_STRATUM}"
            )
        selection_log["strata"][stratum] = {
            "candidate_count": len(per_stratum_candidates[stratum]),
            "tried_before_quota_filled": tried,
            "selected": [r.full_name for r in chosen],
            "clone_errors": errors[:20],
        }
        selected.extend(chosen)
    selected.sort(key=lambda x: (x.stratum, x.full_name))
    return selected, selection_log


def find_requirement_files(repo_dir: Path) -> list[Path]:
    result: list[Path] = []
    max_depth = 4
    for path in repo_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_dir)
        if len(rel.parts) > max_depth:
            continue
        if any(part in {".git", ".venv", "venv", "node_modules", "__pycache__"} for part in rel.parts):
            continue
        name = path.name.lower()
        if re.match(r"requirements([._-].+)?\.txt$", name):
            result.append(path)
    return sorted(set(result))


def parse_pinned_specs(req_file: Path) -> list[str]:
    specs: list[str] = []
    for raw_line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-", "--")):
            continue
        if " @ " in line:
            continue
        if "==" not in line:
            continue
        spec = line.split("#", 1)[0].strip()
        if spec:
            specs.append(spec)
    return specs


def run_pip_audit(repo: RepoSelection) -> dict:
    requirement_files = find_requirement_files(repo.clone_dir)
    pinned_specs: list[str] = []
    for req in requirement_files:
        pinned_specs.extend(parse_pinned_specs(req))
    pinned_specs = sorted(set(pinned_specs))

    out = {
        "full_name": repo.full_name,
        "stratum": repo.stratum,
        "requirement_file_count": len(requirement_files),
        "pinned_spec_count": len(pinned_specs),
        "requirement_files": [str(p.relative_to(repo.clone_dir)) for p in requirement_files],
        "audited_package_count": 0,
        "status": "no_pinned_specs" if not pinned_specs else "not_run",
        "returncode": None,
        "stdout_tail": "",
        "stderr_tail": "",
    }
    if not pinned_specs:
        return out

    ensure_dir(TMP_DIR)
    req_path = TMP_DIR / f"{repo_slug(repo.full_name)}.requirements.txt"
    req_path.write_text("\n".join(pinned_specs) + "\n", encoding="utf-8")

    cmd = [
        str(PIP_AUDIT_BIN),
        "--dry-run",
        "--no-deps",
        "--disable-pip",
        "--cache-dir",
        "/tmp/pip-audit-cache",
        "--progress-spinner",
        "off",
        "--format",
        "json",
        "-r",
        str(req_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    merged = (proc.stdout or "") + "\n" + (proc.stderr or "")
    match = re.search(r"Dry run: would have audited (\\d+) packages", merged)
    out["audited_package_count"] = int(match.group(1)) if match else 0
    out["returncode"] = proc.returncode
    out["status"] = "ok" if proc.returncode == 0 else "error"
    out["stdout_tail"] = (proc.stdout or "")[-1500:]
    out["stderr_tail"] = (proc.stderr or "")[-1500:]
    return out


def run_syft(repo: RepoSelection) -> dict:
    cmd = [str(SYFT_BIN), f"dir:{repo.clone_dir}", "-o", "json"]
    env = {
        **os.environ,
        "SYFT_CACHE_DIR": "/tmp/syft-cache",
        "SYFT_CHECK_FOR_APP_UPDATE": "false",
    }
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=360, env=env)
    result = {
        "full_name": repo.full_name,
        "stratum": repo.stratum,
        "status": "ok" if proc.returncode == 0 else "error",
        "returncode": proc.returncode,
        "artifact_count": 0,
        "artifact_type_counts": {},
        "metadata_type_counts": {},
        "stderr_tail": (proc.stderr or "")[-1500:],
    }
    if proc.returncode != 0:
        return result

    obj = json.loads(proc.stdout)
    artifacts = obj.get("artifacts", [])
    artifact_type_counts = Counter(a.get("type", "") for a in artifacts)
    metadata_type_counts = Counter(a.get("metadataType", "") for a in artifacts)
    result["artifact_count"] = len(artifacts)
    result["artifact_type_counts"] = dict(artifact_type_counts)
    result["metadata_type_counts"] = dict(metadata_type_counts)
    return result


def artifact_ground_truth(row: dict) -> dict[str, bool]:
    return {
        "package": (row.get("package_dependency_count") or 0) > 0,
        "model": bool(row.get("uses_models")),
        "dataset": bool(row.get("uses_datasets")),
        "service": bool(row.get("uses_services")),
        "runtime": bool(row.get("uses_runtime")),
        "workflow": bool(row.get("uses_workflows")),
        "evaluation": (row.get("evaluation_dataset_ids_count") or 0) > 0
        or (row.get("cards_with_evaluation_section_count") or 0) > 0,
    }


def pip_audit_detection(pip_row: dict) -> dict[str, bool]:
    detected_package = pip_row.get("status") == "ok" and (pip_row.get("pinned_spec_count") or 0) > 0
    return {
        "package": detected_package,
        "model": False,
        "dataset": False,
        "service": False,
        "runtime": False,
        "workflow": False,
        "evaluation": False,
    }


def syft_detection(syft_row: dict) -> dict[str, bool]:
    type_counts = syft_row.get("artifact_type_counts", {})
    metadata_counts = syft_row.get("metadata_type_counts", {})
    python_count = int(type_counts.get("python", 0))
    github_action_count = int(type_counts.get("github-action", 0)) + int(type_counts.get("github-action-workflow", 0))
    docker_like = any("docker" in key.lower() for key in type_counts.keys())
    workflow_like = github_action_count > 0 or any("workflow" in key.lower() for key in metadata_counts.keys())
    return {
        "package": python_count > 0,
        "model": False,
        "dataset": False,
        "service": False,
        "runtime": docker_like,
        "workflow": workflow_like,
        "evaluation": False,
    }


def summarize_coverage(
    selected: list[RepoSelection],
    repo_metrics: dict[str, dict],
    pip_results: dict[str, dict],
    syft_results: dict[str, dict],
) -> dict:
    per_repo = []
    for repo in selected:
        row = repo_metrics[repo.full_name]
        gt = artifact_ground_truth(row)
        pip_det = pip_audit_detection(pip_results[repo.full_name])
        syft_det = syft_detection(syft_results[repo.full_name])
        per_repo.append(
            {
                "full_name": repo.full_name,
                "stratum": repo.stratum,
                "ground_truth": gt,
                "pip_audit_detected": pip_det,
                "syft_detected": syft_det,
                "pip_audit_audited_packages": pip_results[repo.full_name].get("audited_package_count", 0),
                "syft_artifact_count": syft_results[repo.full_name].get("artifact_count", 0),
            }
        )

    summary = {
        "sample_size": len(selected),
        "class_summary": {},
        "pip_audit_run_success_count": sum(1 for r in pip_results.values() if r.get("status") == "ok"),
        "syft_run_success_count": sum(1 for r in syft_results.values() if r.get("status") == "ok"),
        "per_repo": per_repo,
    }
    for klass in ARTIFACT_CLASSES:
        gt_count = sum(1 for row in per_repo if row["ground_truth"][klass])
        pip_count = sum(1 for row in per_repo if row["pip_audit_detected"][klass])
        syft_count = sum(1 for row in per_repo if row["syft_detected"][klass])
        summary["class_summary"][klass] = {
            "ground_truth_repos": gt_count,
            "pip_audit_detected_repos": pip_count,
            "syft_detected_repos": syft_count,
            "pip_audit_recall": 0.0 if gt_count == 0 else pip_count / gt_count,
            "syft_recall": 0.0 if gt_count == 0 else syft_count / gt_count,
        }
    return summary


def build_representativeness(
    selected: list[RepoSelection], repo_metrics: dict[str, dict], candidate_meta: dict[str, dict]
) -> dict:
    sample_names = {r.full_name for r in selected}
    tier_b_names = set(repo_metrics)
    sample_rows = [repo_metrics[n] for n in sample_names]
    tier_b_rows = [repo_metrics[n] for n in tier_b_names]

    def median_star(rows: list[dict]) -> float:
        stars = [int(r.get("stargazers_count") or 0) for r in rows]
        return float(statistics.median(stars)) if stars else 0.0

    strata_sample = Counter(candidate_meta[n]["stratum"] for n in sample_names)
    strata_tier_b = Counter(candidate_meta[n]["stratum"] for n in tier_b_names)
    return {
        "sample_size": len(sample_names),
        "tier_b_size": len(tier_b_names),
        "median_stars_sample": median_star(sample_rows),
        "median_stars_tier_b": median_star(tier_b_rows),
        "mean_package_deps_sample": statistics.mean((r.get("package_dependency_count") or 0) for r in sample_rows),
        "mean_package_deps_tier_b": statistics.mean((r.get("package_dependency_count") or 0) for r in tier_b_rows),
        "strata_sample": dict(strata_sample),
        "strata_tier_b": dict(strata_tier_b),
    }


def generate_tool_baseline_table(summary: dict) -> None:
    lines = [
        r"\begin{table*}[t]",
        r"\centering",
        (
            r"\caption{Real-tool baseline coverage on the fixed 30-repository stratified sample "
            r"(5 repositories per stratum). Ground truth is the artifact-aware extractor; tool detection "
            r"is measured by observed outputs from \texttt{pip-audit} and \texttt{syft}. "
            r"\texttt{pip-audit} is executed in offline dry-run mode over pinned requirement entries "
            r"(\texttt{--dry-run --no-deps --disable-pip}); run success is "
            f"{summary['pip_audit_run_success_count']}/30. \\texttt{{syft}} run success is {summary['syft_run_success_count']}/30."
            r"}"
        ),
        r"\label{tab:tool-baseline-coverage}",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{4.2pt}",
        r"\resizebox{\textwidth}{!}{%",
        r"\begin{tabular}{lrrrrrr}",
        r"\toprule",
        r"Artifact class & Ground truth repos$\uparrow$ & pip-audit detect$\uparrow$ & pip-audit recall$\uparrow$ & syft detect$\uparrow$ & syft recall$\uparrow$ & Gap note \\",
        r"\midrule",
    ]
    notes = {
        "package": "pip-audit coverage depends on pinned/resolvable requirements; syft scans manifest artifacts directly.",
        "model": "Model IDs are outside package/SBOM scope.",
        "dataset": "Dataset IDs are outside package/SBOM scope.",
        "service": "Provider bindings are not first-class package artifacts.",
        "runtime": "Repository-directory scans rarely recover runtime bindings.",
        "workflow": "syft captures workflow/action references; pip-audit does not.",
        "evaluation": "Evaluation links/sections are not package/SBOM artifacts.",
    }
    for klass in ARTIFACT_CLASSES:
        row = summary["class_summary"][klass]
        lines.append(
            f"{klass.capitalize()} & {row['ground_truth_repos']} & {row['pip_audit_detected_repos']} & {row['pip_audit_recall']:.3f} & "
            f"{row['syft_detected_repos']} & {row['syft_recall']:.3f} & {notes[klass]} \\\\"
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
    (TABLE_DIR / "tool_baseline_table.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_representativeness_table(rep: dict) -> None:
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Representativeness check for the fixed 30-repository tool-baseline sample against Tier~B ($n=1000$).}",
        r"\label{tab:sample-representativeness}",
        r"\scriptsize",
        r"\begin{tabular}{lrr}",
        r"\toprule",
        r"Metric & Tier~B & Sample-30 \\",
        r"\midrule",
        f"Median stars & {rep['median_stars_tier_b']:.1f} & {rep['median_stars_sample']:.1f} \\\\",
        f"Mean package dependencies & {rep['mean_package_deps_tier_b']:.1f} & {rep['mean_package_deps_sample']:.1f} \\\\",
        r"\bottomrule",
        r"\end{tabular}",
        r"\vspace{2pt}",
        r"\begin{tabular}{lrr}",
        r"\toprule",
        r"Stratum & Tier~B count & Sample-30 count \\",
        r"\midrule",
    ]
    for stratum in STRATA:
        lines.append(
            f"{stratum.replace('_', ' ')} & {rep['strata_tier_b'].get(stratum, 0)} & {rep['strata_sample'].get(stratum, 0)} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    (TABLE_DIR / "sample_representativeness_table.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_selection_rule() -> None:
    rule = f"""# Tool Baseline 30-Repository Selection Rule

- Source population: Tier-B merged corpus (`derived_round12_full/repo_metrics.jsonl`, n=1000).
- Candidate metadata: merged round1 + round2 stratified candidate files.
- Strata: {", ".join(STRATA)}.
- Eligibility:
  - Repository must be in Tier-B merged corpus.
  - `package_dependency_count > 0` in Tier-B repo metrics.
  - Repository is cloneable via `git clone --depth 1`.
- Sampling:
  - Fixed random seed: `{SEED}`.
  - Stratified random sampling with equal quota `{QUOTA_PER_STRATUM}` per stratum.
  - Candidates are shuffled deterministically per stratum; first clone-successful repositories fill quota.
- Output size: `{QUOTA_PER_STRATUM * len(STRATA)}` repositories.
"""
    (OUT_DIR / "selection_rule.md").write_text(rule, encoding="utf-8")


def write_sample_files(selected: list[RepoSelection]) -> None:
    rows = [
        {
            "full_name": repo.full_name,
            "stratum": repo.stratum,
            "stargazers_count": repo.stargazers_count,
            "pushed_at": repo.pushed_at,
            "clone_dir": str(repo.clone_dir),
        }
        for repo in selected
    ]
    with (OUT_DIR / "sample_repos_30.jsonl").open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    with (OUT_DIR / "sample_repos_30.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    ensure_dir(OUT_DIR)
    ensure_dir(REPOS_DIR)
    ensure_dir(TMP_DIR)

    if not PIP_AUDIT_BIN.exists():
        raise RuntimeError(f"pip-audit binary not found: {PIP_AUDIT_BIN}")
    if not SYFT_BIN.exists():
        raise RuntimeError(f"syft binary not found: {SYFT_BIN}")

    repo_metrics = load_repo_metrics()
    candidate_meta = load_candidate_meta(repo_metrics)
    selected, selection_log = select_sample_repos(repo_metrics, candidate_meta)

    write_selection_rule()
    write_sample_files(selected)
    write_json(OUT_DIR / "selection_log.json", selection_log)

    pip_results: dict[str, dict] = {}
    syft_results: dict[str, dict] = {}
    for repo in selected:
        pip_results[repo.full_name] = run_pip_audit(repo)
        syft_results[repo.full_name] = run_syft(repo)

    with (OUT_DIR / "pip_audit_results.jsonl").open("w", encoding="utf-8") as handle:
        for repo in selected:
            handle.write(json.dumps(pip_results[repo.full_name], sort_keys=True) + "\n")
    with (OUT_DIR / "syft_results.jsonl").open("w", encoding="utf-8") as handle:
        for repo in selected:
            handle.write(json.dumps(syft_results[repo.full_name], sort_keys=True) + "\n")

    summary = summarize_coverage(selected, repo_metrics, pip_results, syft_results)
    representativeness = build_representativeness(selected, repo_metrics, candidate_meta)
    write_json(OUT_DIR / "tool_coverage_summary.json", summary)
    write_json(OUT_DIR / "sample_representativeness.json", representativeness)

    generate_tool_baseline_table(summary)
    generate_representativeness_table(representativeness)

    print("Generated baseline artifacts:")
    print(f"- sample size: {len(selected)}")
    print(f"- output dir: {OUT_DIR}")
    print(f"- tool baseline table: {TABLE_DIR / 'tool_baseline_table.tex'}")
    print(f"- representativeness table: {TABLE_DIR / 'sample_representativeness_table.tex'}")


if __name__ == "__main__":
    main()
