"""H4 typed-100 SBOM tool baselines driver.

Runs pip-audit / syft / cdxgen / trivy on the typed-100 stratified sample
(25 train + 25 infer + 25 toolkit + 25 eval). Outputs per-tool JSONL and
a combined detection summary; ground-truth recall computed separately
in Phase 3 once LLM-A/B/C triangulation labels are available.

Resume-safe: existing JSONL rows are reused; only missing repos are run.
Repos clone to /tmp/h4_typed100_repos/ to avoid iCloud sync.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
DATA_DIR = PROJECT_DIR / "data"

CORPUS_JSONL = DATA_DIR / "h4_ai_native_baselines" / "results_by_repo_typed100.jsonl"
LABELS_CSV = DATA_DIR / "h1_repo_typing_v1" / "labels.csv"

OUT_DIR = DATA_DIR / "tool_baseline_typed100"
REPOS_DIR = Path("/tmp/h4_typed100_repos")
TMP_DIR = OUT_DIR / "tmp"

PIP_AUDIT_RESULTS = OUT_DIR / "pip_audit_results.jsonl"
SYFT_RESULTS = OUT_DIR / "syft_results.jsonl"
CDXGEN_RESULTS = OUT_DIR / "cdxgen_results.jsonl"
TRIVY_RESULTS = OUT_DIR / "trivy_results.jsonl"
DETECTION_SUMMARY = OUT_DIR / "detection_summary.json"
CORPUS_CSV = OUT_DIR / "typed100_corpus.csv"

PIP_AUDIT_BIN = PROJECT_DIR / ".venv39" / "bin" / "pip-audit"
SYFT_BIN = PROJECT_DIR / "bin" / "syft"
TRIVY_BIN = PROJECT_DIR / "bin" / "trivy"
CDXGEN_CMD = ["npx", "-y", "@cyclonedx/cdxgen"]

ARTIFACT_CLASSES = [
    "package", "model", "dataset", "service",
    "runtime", "workflow", "evaluation",
]
TOOLS = ["pip_audit", "syft", "cdxgen", "trivy"]
REQUIREMENT_BASENAMES = (
    "requirements.txt", "requirements-dev.txt", "requirements-train.txt",
    "requirements_train.txt", "requirements-eval.txt", "requirements-base.txt",
)


@dataclass
class RepoRow:
    full_name: str
    stratum: str
    clone_dir: Path


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def repo_slug(full_name: str) -> str:
    return full_name.replace("/", "__")


def load_corpus() -> list[RepoRow]:
    labels: dict[str, str] = {}
    with LABELS_CSV.open() as fh:
        for row in csv.DictReader(fh):
            labels[row["full_name"]] = row["type"]
    repos: list[RepoRow] = []
    with CORPUS_JSONL.open() as fh:
        for line in fh:
            obj = json.loads(line)
            full_name = obj["full_name"]
            stratum = labels.get(full_name)
            if stratum is None:
                raise RuntimeError(f"Missing stratum label for {full_name}")
            repos.append(RepoRow(full_name, stratum, REPOS_DIR / repo_slug(full_name)))
    repos.sort(key=lambda r: (r.stratum, r.full_name))
    return repos


def clone_repo(repo: RepoRow, depth: int = 1) -> dict:
    if repo.clone_dir.exists() and (repo.clone_dir / ".git").exists():
        return {"full_name": repo.full_name, "status": "cached", "stratum": repo.stratum}
    ensure_dir(REPOS_DIR)
    url = f"https://github.com/{repo.full_name}.git"
    cmd = ["git", "clone", "--depth", str(depth), "--quiet", url, str(repo.clone_dir)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    return {
        "full_name": repo.full_name,
        "stratum": repo.stratum,
        "status": "ok" if proc.returncode == 0 else "error",
        "returncode": proc.returncode,
        "stderr_tail": (proc.stderr or "")[-1500:],
    }


def find_requirement_files(clone_dir: Path) -> list[Path]:
    found: list[Path] = []
    if not clone_dir.exists():
        return found
    for name in REQUIREMENT_BASENAMES:
        path = clone_dir / name
        if path.is_file():
            found.append(path)
    return found


def parse_pinned_specs(req_file: Path) -> list[str]:
    specs: list[str] = []
    try:
        text = req_file.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return specs
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(("-", "--")) or " @ " in line or "==" not in line:
            continue
        spec = line.split("#", 1)[0].strip()
        if spec:
            specs.append(spec)
    return specs


def run_pip_audit(repo: RepoRow) -> dict:
    req_files = find_requirement_files(repo.clone_dir)
    pinned = sorted({s for f in req_files for s in parse_pinned_specs(f)})
    out = {
        "full_name": repo.full_name,
        "stratum": repo.stratum,
        "requirement_file_count": len(req_files),
        "pinned_spec_count": len(pinned),
        "audited_package_count": 0,
        "status": "no_pinned_specs" if not pinned else "not_run",
        "returncode": None,
        "stderr_tail": "",
    }
    if not pinned:
        return out
    ensure_dir(TMP_DIR)
    req_path = TMP_DIR / f"{repo_slug(repo.full_name)}.requirements.txt"
    req_path.write_text("\n".join(pinned) + "\n", encoding="utf-8")
    cmd = [
        str(PIP_AUDIT_BIN), "--dry-run", "--no-deps", "--disable-pip",
        "--cache-dir", "/tmp/pip-audit-cache",
        "--progress-spinner", "off", "--format", "json", "-r", str(req_path),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        out["status"] = "timeout"
        return out
    merged = (proc.stdout or "") + "\n" + (proc.stderr or "")
    match = re.search(r"Dry run: would have audited (\d+) packages", merged)
    out["audited_package_count"] = int(match.group(1)) if match else 0
    out["returncode"] = proc.returncode
    out["status"] = "ok" if proc.returncode == 0 else "error"
    out["stderr_tail"] = (proc.stderr or "")[-1500:]
    return out


def run_syft(repo: RepoRow) -> dict:
    cmd = [str(SYFT_BIN), f"dir:{repo.clone_dir}", "-o", "json"]
    env = {**os.environ, "SYFT_CACHE_DIR": "/tmp/syft-cache", "SYFT_CHECK_FOR_APP_UPDATE": "false"}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=360, env=env)
    except subprocess.TimeoutExpired:
        return {"full_name": repo.full_name, "stratum": repo.stratum, "status": "timeout"}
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
    try:
        obj = json.loads(proc.stdout)
    except json.JSONDecodeError:
        result["status"] = "json_parse_error"
        return result
    artifacts = obj.get("artifacts", [])
    result["artifact_count"] = len(artifacts)
    result["artifact_type_counts"] = dict(Counter(a.get("type", "") for a in artifacts))
    result["metadata_type_counts"] = dict(Counter(a.get("metadataType", "") for a in artifacts))
    return result


def run_cdxgen(repo: RepoRow, timeout_s: int = 600) -> dict:
    out_dir = OUT_DIR / "cdxgen_json"
    ensure_dir(out_dir)
    out_file = out_dir / f"{repo_slug(repo.full_name)}.json"
    cmd = [*CDXGEN_CMD, "-t", "python", "-o", str(out_file), str(repo.clone_dir)]
    row = {
        "full_name": repo.full_name,
        "stratum": repo.stratum,
        "status": "not_run",
        "returncode": None,
        "component_count": 0,
        "component_type_counts": {},
    }
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, cwd=PROJECT_DIR)
    except subprocess.TimeoutExpired:
        row["status"] = "timeout"
        return row
    row["returncode"] = proc.returncode
    row["status"] = "ok" if proc.returncode == 0 and out_file.exists() else "error"
    if row["status"] != "ok":
        row["stderr_tail"] = (proc.stderr or "")[-1500:]
        return row
    try:
        payload = json.loads(out_file.read_text(encoding="utf-8"))
    except Exception:
        row["status"] = "json_parse_error"
        return row
    components = payload.get("components") or []
    row["component_count"] = len(components)
    row["component_type_counts"] = dict(Counter(str(c.get("type") or "") for c in components))
    return row


def run_trivy(repo: RepoRow, timeout_s: int = 600) -> dict:
    out_dir = OUT_DIR / "trivy_json"
    ensure_dir(out_dir)
    out_file = out_dir / f"{repo_slug(repo.full_name)}.json"
    cmd = [
        str(TRIVY_BIN), "fs", "--format", "json",
        "--scanners", "vuln,misconfig",
        "--db-repository", "ghcr.io/aquasecurity/trivy-db:2",
        "--skip-check-update", "--quiet",
        "-o", str(out_file), str(repo.clone_dir),
    ]
    env = {**os.environ, "TRIVY_CACHE_DIR": str(OUT_DIR / "trivy_cache"),
           "TRIVY_CHECK_FOR_APP_UPDATE": "false"}
    row = {
        "full_name": repo.full_name,
        "stratum": repo.stratum,
        "status": "not_run",
        "returncode": None,
        "result_count": 0,
        "class_counts": {},
        "type_counts": {},
    }
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, cwd=PROJECT_DIR, env=env)
    except subprocess.TimeoutExpired:
        row["status"] = "timeout"
        return row
    row["returncode"] = proc.returncode
    row["status"] = "ok" if proc.returncode == 0 and out_file.exists() else "error"
    if row["status"] != "ok":
        row["stderr_tail"] = (proc.stderr or "")[-1500:]
        return row
    try:
        payload = json.loads(out_file.read_text(encoding="utf-8"))
    except Exception:
        row["status"] = "json_parse_error"
        return row
    results = payload.get("Results") or []
    row["result_count"] = len(results)
    row["class_counts"] = dict(Counter(str(r.get("Class") or "") for r in results))
    row["type_counts"] = dict(Counter(str(r.get("Type") or "") for r in results))
    return row


def detect_pip_audit(row: dict) -> dict[str, bool]:
    detected = row.get("status") == "ok" and (row.get("pinned_spec_count") or 0) > 0
    return {k: (k == "package" and detected) for k in ARTIFACT_CLASSES}


def detect_syft(row: dict) -> dict[str, bool]:
    tc = row.get("artifact_type_counts", {})
    mc = row.get("metadata_type_counts", {})
    python_n = int(tc.get("python", 0))
    gh_action = int(tc.get("github-action", 0)) + int(tc.get("github-action-workflow", 0))
    docker_like = any("docker" in k.lower() for k in tc.keys())
    workflow_like = gh_action > 0 or any("workflow" in k.lower() for k in mc.keys())
    return {
        "package": python_n > 0, "model": False, "dataset": False, "service": False,
        "runtime": docker_like, "workflow": workflow_like, "evaluation": False,
    }


def detect_cdxgen(row: dict) -> dict[str, bool]:
    return {
        "package": (row.get("component_count") or 0) > 0,
        "model": False, "dataset": False, "service": False,
        "runtime": False, "workflow": False, "evaluation": False,
    }


def detect_trivy(row: dict) -> dict[str, bool]:
    cc = row.get("class_counts", {})
    tc = row.get("type_counts", {})
    has_pkg = "lang-pkgs" in cc
    has_runtime = "dockerfile" in tc or any("docker" in k.lower() for k in tc.keys())
    has_workflow = any("github" in k.lower() or "workflow" in k.lower() for k in tc.keys())
    return {
        "package": has_pkg, "model": False, "dataset": False, "service": False,
        "runtime": has_runtime, "workflow": has_workflow, "evaluation": False,
    }


def load_jsonl(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    out = {}
    with path.open() as fh:
        for line in fh:
            line = line.strip()
            if line:
                obj = json.loads(line)
                out[obj["full_name"]] = obj
    return out


def append_jsonl(path: Path, row: dict) -> None:
    ensure_dir(path.parent)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")


def write_jsonl(path: Path, rows: list[dict]) -> None:
    ensure_dir(path.parent)
    with path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="H4 typed-100 SBOM tool runner")
    parser.add_argument("--limit", type=int, default=None, help="Process at most N repos (smoke test)")
    parser.add_argument("--skip-clone", action="store_true", help="Assume repos already cloned")
    parser.add_argument("--only-tool", choices=TOOLS, help="Run only one tool")
    parser.add_argument("--start", type=int, default=0, help="Start index in sorted corpus")
    args = parser.parse_args()

    ensure_dir(OUT_DIR)
    ensure_dir(REPOS_DIR)

    corpus = load_corpus()
    if args.limit is not None:
        corpus = corpus[args.start:args.start + args.limit]

    # Persist corpus CSV for reproducibility
    with CORPUS_CSV.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["full_name", "stratum", "clone_dir"])
        for r in corpus:
            w.writerow([r.full_name, r.stratum, str(r.clone_dir)])

    pip_existing = load_jsonl(PIP_AUDIT_RESULTS)
    syft_existing = load_jsonl(SYFT_RESULTS)
    cdx_existing = load_jsonl(CDXGEN_RESULTS)
    tri_existing = load_jsonl(TRIVY_RESULTS)

    for idx, repo in enumerate(corpus, 1):
        print(f"[{idx:03d}/{len(corpus)}] {repo.stratum}/{repo.full_name}", flush=True)

        if not args.skip_clone:
            cl = clone_repo(repo)
            if cl["status"] not in ("ok", "cached"):
                print(f"    clone FAIL: {cl.get('stderr_tail', '')[:200]}", flush=True)
                continue

        if not repo.clone_dir.exists():
            print(f"    no clone dir, skipping", flush=True)
            continue

        if (args.only_tool in (None, "pip_audit")) and repo.full_name not in pip_existing:
            r = run_pip_audit(repo)
            append_jsonl(PIP_AUDIT_RESULTS, r)
            print(f"    pip-audit: {r['status']} (pinned={r['pinned_spec_count']})", flush=True)

        if (args.only_tool in (None, "syft")) and repo.full_name not in syft_existing:
            r = run_syft(repo)
            append_jsonl(SYFT_RESULTS, r)
            print(f"    syft: {r['status']} (artifacts={r.get('artifact_count', 0)})", flush=True)

        if (args.only_tool in (None, "cdxgen")) and repo.full_name not in cdx_existing:
            r = run_cdxgen(repo)
            append_jsonl(CDXGEN_RESULTS, r)
            print(f"    cdxgen: {r['status']} (components={r.get('component_count', 0)})", flush=True)

        if (args.only_tool in (None, "trivy")) and repo.full_name not in tri_existing:
            r = run_trivy(repo)
            append_jsonl(TRIVY_RESULTS, r)
            print(f"    trivy: {r['status']} (results={r.get('result_count', 0)})", flush=True)

    # Reload all rows post-run for summary
    pip_rows = load_jsonl(PIP_AUDIT_RESULTS)
    syft_rows = load_jsonl(SYFT_RESULTS)
    cdx_rows = load_jsonl(CDXGEN_RESULTS)
    tri_rows = load_jsonl(TRIVY_RESULTS)

    per_repo = []
    for repo in corpus:
        per_repo.append({
            "full_name": repo.full_name,
            "stratum": repo.stratum,
            "pip_audit_detected": detect_pip_audit(pip_rows.get(repo.full_name, {})),
            "syft_detected": detect_syft(syft_rows.get(repo.full_name, {})),
            "cdxgen_detected": detect_cdxgen(cdx_rows.get(repo.full_name, {})),
            "trivy_detected": detect_trivy(tri_rows.get(repo.full_name, {})),
        })

    summary = {
        "sample_size": len(corpus),
        "tool_run_success": {
            "pip_audit": sum(1 for r in pip_rows.values() if r.get("status") == "ok"),
            "syft": sum(1 for r in syft_rows.values() if r.get("status") == "ok"),
            "cdxgen": sum(1 for r in cdx_rows.values() if r.get("status") == "ok"),
            "trivy": sum(1 for r in tri_rows.values() if r.get("status") == "ok"),
        },
        "by_class_detection_count": {},
        "per_repo": per_repo,
    }
    for klass in ARTIFACT_CLASSES:
        summary["by_class_detection_count"][klass] = {
            tool: sum(1 for r in per_repo if r[f"{tool}_detected"][klass])
            for tool in TOOLS
        }
    DETECTION_SUMMARY.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"\nWrote {DETECTION_SUMMARY}")
    print(f"Tool success: {summary['tool_run_success']}")
    print(f"Detection counts (AI-identity check):")
    for klass in ("model", "dataset", "service"):
        counts = summary["by_class_detection_count"][klass]
        print(f"  {klass}: pip={counts['pip_audit']} syft={counts['syft']} cdx={counts['cdxgen']} trivy={counts['trivy']}")


if __name__ == "__main__":
    main()
