#!/usr/bin/env python3
"""
Longitudinal Mini-Study: Structural Drift in AI Supply Chains (6-month window).

Compares dependency-relevant files between T1 (2025-09-23) and T2 (2026-03-23)
for 10 high-profile AI repositories from our Tier-B sample.

Uses `gh api` CLI (authenticated) for all GitHub interactions.
Outputs:
  - data/longitudinal_mini_summary.json   (structured results)
  - tables/longitudinal_mini_table.tex    (LaTeX table for paper)

Usage:
    python run_longitudinal_mini.py
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import re
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Union

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

T1_DATE = "2025-09-23T23:59:59Z"
T2_DATE = "2026-03-23T23:59:59Z"
T1_LABEL = "2025-09-23"
T2_LABEL = "2026-03-23"

# 10 high-profile repos: chosen for high stars AND high artifact diversity
# (diversity >= 4) so that dependency drift is meaningful for the supply-chain
# narrative.  All are in our Tier-B sample (n=1000).
REPOS = [
    "huggingface/transformers",       # 158K stars, div=6
    "langchain-ai/langchain",         # 131K stars, div=3
    "open-webui/open-webui",          # 128K stars, div=3
    "ggml-org/llama.cpp",             # 99K stars,  div=5
    "browser-use/browser-use",        # 82K stars,  div=4
    "vllm-project/vllm",              # 74K stars,  div=4
    "huggingface/diffusers",          # 33K stars,  div=6
    "microsoft/autogen",              # 56K stars,  div=4
    "mem0ai/mem0",                    # 51K stars,  div=4
    "BerriAI/litellm",               # 40K stars,  div=6
]

# Dependency-relevant file patterns (matched case-insensitively)
DEP_FILE_PATTERNS = [
    r"requirements.*\.txt$",
    r"pyproject\.toml$",
    r"setup\.py$",
    r"setup\.cfg$",
    r"Pipfile$",
    r"poetry\.lock$",
    r"Cargo\.toml$",
    r"CMakeLists\.txt$",
    r"Dockerfile",
    r"docker-compose",
    r"\.github/workflows/.*\.ya?ml$",
]

SCRIPT_DIR = Path(__file__).resolve().parent
DATA_DIR = SCRIPT_DIR / "data"
TABLE_DIR = SCRIPT_DIR / "tables"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def gh_api(endpoint: str, jq_filter: Optional[str] = None,
           paginate: bool = True, timeout_s: int = 90) -> Union[dict, list, str]:
    """Call `gh api` and return parsed JSON."""
    cmd = ["gh", "api", endpoint]
    if paginate:
        cmd.append("--paginate")
    if jq_filter:
        cmd += ["--jq", jq_filter]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    if result.returncode != 0:
        raise RuntimeError(f"gh api failed: {result.stderr.strip()}")
    raw = result.stdout.strip()
    if not raw:
        return [] if jq_filter else {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def gh_api_raw(endpoint: str) -> dict:
    """Call `gh api` returning raw JSON (no jq, no paginate)."""
    cmd = ["gh", "api", endpoint]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise RuntimeError(f"gh api failed for {endpoint}: {result.stderr.strip()}")
    return json.loads(result.stdout)


def get_commit_sha_at(repo: str, date: str) -> str:
    """Get the SHA of the latest commit on the default branch at or before `date`."""
    data = gh_api_raw(f"repos/{repo}/commits?until={date}&per_page=1")
    if not data:
        raise ValueError(f"No commits found for {repo} before {date}")
    return data[0]["sha"]


def get_head_sha(repo: str) -> str:
    """Get the SHA of the latest commit on the default branch."""
    data = gh_api_raw(f"repos/{repo}/commits?per_page=1")
    return data[0]["sha"]


def get_stars(repo: str) -> int:
    """Get current star count."""
    data = gh_api_raw(f"repos/{repo}")
    return data.get("stargazers_count", 0)


def count_releases_in_window(repo: str, since: str, until: str) -> int:
    """Count releases published between since and until.

    Paginates manually and stops early once we pass the window to avoid
    timeout on repos with thousands of releases (e.g., llama.cpp).
    """
    count = 0
    page = 1
    while True:
        try:
            data = gh_api_raw(
                f"repos/{repo}/releases?per_page=100&page={page}"
            )
        except RuntimeError:
            break
        if not data:
            break
        past_window = False
        for rel in data:
            pub = rel.get("published_at", "")
            if not pub:
                continue
            if pub < since:
                past_window = True
                break
            if since <= pub <= until:
                count += 1
        if past_window or len(data) < 100:
            break
        page += 1
        if page > 20:  # safety limit
            break
    return count


def is_dep_file(filename: str) -> bool:
    """Check if filename matches any dependency-relevant pattern."""
    for pat in DEP_FILE_PATTERNS:
        if re.search(pat, filename, re.IGNORECASE):
            return True
    return False


def get_file_at_ref(repo: str, filepath: str, ref: str) -> Optional[str]:
    """Get decoded file content at a specific git ref. Returns None on 404."""
    try:
        data = gh_api_raw(f"repos/{repo}/contents/{filepath}?ref={ref}")
        if data.get("encoding") == "base64":
            return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
        return data.get("content", "")
    except RuntimeError:
        return None


def parse_requirements_txt(content: str) -> Set[str]:
    """Extract package names from requirements.txt content."""
    pkgs = set()
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Handle version specifiers: pkg>=1.0, pkg==1.0, pkg[extra]>=1.0
        name = re.split(r"[>=<!\[;@\s]", line)[0].strip().lower()
        if name:
            pkgs.add(name)
    return pkgs


def parse_pyproject_deps(content: str) -> Set[str]:
    """Extract dependency names from pyproject.toml (best-effort regex).

    Handles two common formats:
    1. PEP 621: dependencies = ["pkg>=1.0", ...] under [project]
    2. Poetry: [tool.poetry.dependencies] with key = "^1.0"
    """
    pkgs = set()  # type: Set[str]

    # --- Strategy 1: PEP 621 array-style dependencies = [...] ---
    # Find 'dependencies = [' and collect quoted entries until ']'
    in_array = False
    bracket_depth = 0
    for line in content.splitlines():
        stripped = line.strip()
        if not in_array:
            if re.match(r"dependencies\s*=\s*\[", stripped):
                in_array = True
                bracket_depth = stripped.count("[") - stripped.count("]")
                # Parse entries on the same line
                for m in re.finditer(r'["\']([a-zA-Z0-9][a-zA-Z0-9._-]*)', stripped):
                    name = re.split(r"[>=<!\[;@\s]", m.group(1))[0].strip().lower()
                    if name:
                        pkgs.add(name)
                if bracket_depth <= 0:
                    in_array = False
                continue
        else:
            bracket_depth += stripped.count("[") - stripped.count("]")
            # Extract package names from quoted strings
            for m in re.finditer(r'["\']([a-zA-Z0-9][a-zA-Z0-9._-]*)', stripped):
                name = re.split(r"[>=<!\[;@\s]", m.group(1))[0].strip().lower()
                if name:
                    pkgs.add(name)
            if bracket_depth <= 0:
                in_array = False

    # --- Strategy 2: Poetry [tool.poetry.dependencies] section ---
    if not pkgs:
        in_poetry = False
        for line in content.splitlines():
            stripped = line.strip()
            if re.match(r"\[tool\.poetry\.dependencies\]", stripped, re.IGNORECASE):
                in_poetry = True
                continue
            if stripped.startswith("[") and in_poetry:
                in_poetry = False
                continue
            if in_poetry:
                m = re.match(r'([a-zA-Z0-9_-]+)\s*=', stripped)
                if m and m.group(1).lower() not in ("python", "version", "name",
                                                      "description", "readme"):
                    pkgs.add(m.group(1).lower())

    return pkgs


def compare_dep_files(repo: str, sha_t1: str, sha_t2: str) -> dict:
    """Compare dependency-relevant files between two commits.

    Returns dict with:
      - dep_files_changed: count of dep files with any diff
      - dep_file_list: list of changed dep filenames
      - total_additions / total_deletions across dep files
    """
    # Use compare API — note it truncates file list at 300 files
    # and has a 250-commit limit for diff, but we get ahead_by for total.
    try:
        data = gh_api_raw(f"repos/{repo}/compare/{sha_t1}...{sha_t2}")
    except RuntimeError as e:
        print(f"  WARNING: compare API failed for {repo}: {e}", file=sys.stderr)
        return {
            "dep_files_changed": -1,
            "dep_file_list": [],
            "total_additions": 0,
            "total_deletions": 0,
            "total_commits": 0,
        }

    total_commits = data.get("total_commits", data.get("ahead_by", 0))
    files = data.get("files", [])

    dep_files = []
    total_add = 0
    total_del = 0
    for f in files:
        fname = f.get("filename", "")
        if is_dep_file(fname):
            dep_files.append({
                "filename": fname,
                "status": f.get("status", ""),
                "additions": f.get("additions", 0),
                "deletions": f.get("deletions", 0),
            })
            total_add += f.get("additions", 0)
            total_del += f.get("deletions", 0)

    return {
        "dep_files_changed": len(dep_files),
        "dep_file_list": [d["filename"] for d in dep_files],
        "total_additions": total_add,
        "total_deletions": total_del,
        "total_commits": total_commits,
    }


def parse_setup_py_deps(content: str) -> Set[str]:
    """Best-effort extraction of install_requires from setup.py."""
    pkgs = set()  # type: Set[str]

    # Find install_requires = [...] block with proper bracket matching
    start_match = re.search(r"install_requires\s*=\s*\[", content)
    if not start_match:
        # Also try: install_requires=list(...)
        start_match = re.search(r"install_requires\s*=\s*list\(\s*", content)
        if not start_match:
            return pkgs

    pos = start_match.end()
    depth = 1
    block_start = pos
    while pos < len(content) and depth > 0:
        ch = content[pos]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        pos += 1
    block = content[block_start:pos - 1]

    # Extract deps["name"] references (e.g., transformers' setup.py)
    for dep_ref in re.finditer(r'deps\[\s*["\']([a-zA-Z0-9._-]+)["\']', block):
        pkgs.add(dep_ref.group(1).lower())

    # Also extract plain quoted package names: "torch>=2.0", 'numpy'
    if not pkgs:
        for name_match in re.finditer(r'["\']([a-zA-Z0-9][a-zA-Z0-9._-]*)', block):
            name = re.split(r"[>=<!\[;@\s]", name_match.group(1))[0].strip().lower()
            if name and name not in ("deps",):
                pkgs.add(name)
    return pkgs


def diff_requirements(repo: str, sha_t1: str, sha_t2: str) -> dict:
    """Try to diff requirements.txt or pyproject.toml between T1 and T2.

    Returns: {added: [...], removed: [...], common_count: int}
    """
    # Try multiple dep file formats in order of preference
    # Include monorepo fallback paths for known projects
    candidates = [
        ("requirements.txt", parse_requirements_txt),
        ("pyproject.toml", parse_pyproject_deps),
        ("setup.py", parse_setup_py_deps),
        # Monorepo / nested fallbacks
        ("libs/langchain/pyproject.toml", parse_pyproject_deps),
        ("python/pyproject.toml", parse_pyproject_deps),
        ("backend/requirements.txt", parse_requirements_txt),
        ("requirements/common.txt", parse_requirements_txt),
        ("python/packages/autogen-core/pyproject.toml", parse_pyproject_deps),
    ]

    for dep_file, parser in candidates:
        content_t1 = get_file_at_ref(repo, dep_file, sha_t1)
        content_t2 = get_file_at_ref(repo, dep_file, sha_t2)

        if content_t1 is not None and content_t2 is not None:
            pkgs_t1 = parser(content_t1)
            pkgs_t2 = parser(content_t2)
            # Skip if parser found nothing (file exists but format not matched)
            if not pkgs_t1 and not pkgs_t2:
                continue
            added = sorted(pkgs_t2 - pkgs_t1)
            removed = sorted(pkgs_t1 - pkgs_t2)
            return {
                "file": dep_file,
                "deps_t1": len(pkgs_t1),
                "deps_t2": len(pkgs_t2),
                "added": added,
                "removed": removed,
                "net_change": len(added) - len(removed),
            }

    return {
        "file": None,
        "deps_t1": 0,
        "deps_t2": 0,
        "added": [],
        "removed": [],
        "net_change": 0,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def process_repo(repo: str) -> dict:
    """Collect all longitudinal metrics for one repo."""
    print(f"\n{'='*60}")
    print(f"Processing: {repo}")
    print(f"{'='*60}")

    # 1. Get current stars
    stars = get_stars(repo)
    print(f"  Stars: {stars:,}")

    # 2. Get commit SHAs at T1 and T2
    sha_t1 = get_commit_sha_at(repo, T1_DATE)
    sha_t2 = get_head_sha(repo)
    print(f"  T1 SHA: {sha_t1[:12]}")
    print(f"  T2 SHA: {sha_t2[:12]}")

    # 3. Count releases in window
    releases = count_releases_in_window(repo, T1_LABEL, T2_LABEL)
    print(f"  Releases (6mo): {releases}")

    # 4. Compare dependency files
    compare = compare_dep_files(repo, sha_t1, sha_t2)
    print(f"  Total commits: {compare['total_commits']}")
    print(f"  Dep files changed: {compare['dep_files_changed']}")
    if compare["dep_file_list"]:
        for df in compare["dep_file_list"][:10]:
            print(f"    - {df}")
        if len(compare["dep_file_list"]) > 10:
            print(f"    ... and {len(compare['dep_file_list']) - 10} more")

    # 5. Diff actual dependency content
    dep_diff = diff_requirements(repo, sha_t1, sha_t2)
    if dep_diff["file"]:
        print(f"  Dep diff (via {dep_diff['file']}):")
        print(f"    T1: {dep_diff['deps_t1']} deps, T2: {dep_diff['deps_t2']} deps")
        print(f"    Added: {dep_diff['added'][:5]}{'...' if len(dep_diff['added']) > 5 else ''}")
        print(f"    Removed: {dep_diff['removed'][:5]}{'...' if len(dep_diff['removed']) > 5 else ''}")
    else:
        print(f"  No parseable dep file found at root level")

    return {
        "repo": repo,
        "stars": stars,
        "sha_t1": sha_t1,
        "sha_t2": sha_t2,
        "releases_6mo": releases,
        "total_commits_6mo": compare["total_commits"],
        "dep_files_changed": compare["dep_files_changed"],
        "dep_file_list": compare["dep_file_list"],
        "dep_additions": compare["total_additions"],
        "dep_deletions": compare["total_deletions"],
        "dep_diff": dep_diff,
    }


def generate_latex_table(results: List[dict], output_path: Path):
    """Generate LaTeX table for the paper."""
    # Sort by stars descending
    results_sorted = sorted(results, key=lambda r: r["stars"], reverse=True)

    lines = []
    lines.append(r"\begin{table}[t]")
    lines.append(r"\centering")
    lines.append(r"\caption{Longitudinal dependency drift over a 6-month window "
                 r"(Sep~2025\,--\,Mar~2026) for 10 high-profile repositories from our "
                 r"Tier-B sample. "
                 r"\emph{Commits}: total commits on the default branch in the window. "
                 r"\emph{Releases}: tagged releases. "
                 r"\emph{DepFiles$\Delta$}: dependency-relevant files "
                 r"(requirements, pyproject, Dockerfile, CI workflows) with at least "
                 r"one change. "
                 r"\emph{+Dep/\textminus Dep}: individual top-level packages added or "
                 r"removed in the primary manifest.}")
    lines.append(r"\label{tab:longitudinal-drift}")
    lines.append(r"\scriptsize")
    lines.append(r"\setlength{\tabcolsep}{3.2pt}")
    lines.append(r"\begin{tabular}{@{}lrrrrrrr@{}}")
    lines.append(r"\toprule")
    lines.append(r"Repository & Stars & Commits & Releases & "
                 r"DepFiles$\Delta$ & Req$\Delta$ & +Dep & \textminus Dep \\")
    lines.append(r"\midrule")

    has_nightly_footnote = False
    for r in results_sorted:
        repo_short = r["repo"].replace("_", r"\_")
        stars_k = f"{r['stars'] / 1000:.0f}k"
        commits = r["total_commits_6mo"]
        releases = r["releases_6mo"]
        dep_files = r["dep_files_changed"]
        net = r["dep_diff"]["net_change"]
        net_str = f"+{net}" if net > 0 else str(net)
        added = len(r["dep_diff"]["added"])
        removed = len(r["dep_diff"]["removed"])

        # Mark extremely high release count (nightly / automated releases)
        rel_str = str(releases)
        if releases > 500:
            rel_str = f"{releases}$^{{\\dagger}}$"
            has_nightly_footnote = True

        # Mark capped commit count
        commit_str = f"{commits:,}"
        if commits >= 10000:
            commit_str = f"$\\geq${commits:,}"

        lines.append(
            rf"\texttt{{{repo_short}}} & {stars_k} & {commit_str} & {rel_str} "
            rf"& {dep_files} & {net_str} & {added} & {removed} \\"
        )

    lines.append(r"\midrule")

    # Summary row
    avg_commits = sum(r["total_commits_6mo"] for r in results) / len(results)
    median_releases = sorted(r["releases_6mo"] for r in results)[len(results) // 2]
    avg_dep_files = sum(r["dep_files_changed"] for r in results) / len(results)
    total_added = sum(len(r["dep_diff"]["added"]) for r in results)
    total_removed = sum(len(r["dep_diff"]["removed"]) for r in results)
    lines.append(
        rf"\textit{{Mean / Total}} & --- & {avg_commits:,.0f} & "
        rf"{median_releases}\textsuperscript{{med}} "
        rf"& {avg_dep_files:.1f} & --- & {total_added} & {total_removed} \\"
    )

    lines.append(r"\bottomrule")
    lines.append(r"\end{tabular}")
    if has_nightly_footnote:
        lines.append(r"\vspace{1pt}")
        lines.append(r"\raggedright\footnotesize{$^\dagger$Includes automated "
                     r"nightly/per-commit releases.}")
    lines.append(r"\end{table}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nLaTeX table written to: {output_path}")


def main():
    print(f"Longitudinal Mini-Study: {T1_LABEL} → {T2_LABEL}")
    print(f"Repos: {len(REPOS)}")

    results = []
    for repo in REPOS:
        try:
            r = process_repo(repo)
            results.append(r)
        except Exception as e:
            print(f"\n  ERROR processing {repo}: {e}", file=sys.stderr)
            results.append({
                "repo": repo,
                "stars": 0,
                "sha_t1": "",
                "sha_t2": "",
                "releases_6mo": 0,
                "total_commits_6mo": 0,
                "dep_files_changed": 0,
                "dep_file_list": [],
                "dep_additions": 0,
                "dep_deletions": 0,
                "dep_diff": {
                    "file": None, "deps_t1": 0, "deps_t2": 0,
                    "added": [], "removed": [], "net_change": 0,
                },
                "error": str(e),
            })

    # Write JSON summary
    summary_path = DATA_DIR / "longitudinal_mini_summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)

    summary = {
        "metadata": {
            "t1": T1_LABEL,
            "t2": T2_LABEL,
            "window_months": 6,
            "n_repos": len(REPOS),
            "generated_at": datetime.now().isoformat(),
            "method": "GitHub API via gh CLI (compare + contents endpoints)",
        },
        "results": results,
        "aggregate": {
            "mean_commits": sum(r["total_commits_6mo"] for r in results) / len(results),
            "mean_releases": sum(r["releases_6mo"] for r in results) / len(results),
            "mean_dep_files_changed": sum(r["dep_files_changed"] for r in results) / len(results),
            "total_deps_added": sum(len(r["dep_diff"]["added"]) for r in results),
            "total_deps_removed": sum(len(r["dep_diff"]["removed"]) for r in results),
            "repos_with_dep_changes": sum(
                1 for r in results if r["dep_files_changed"] > 0
            ),
        },
    }

    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8")
    print(f"\nJSON summary written to: {summary_path}")

    # Generate LaTeX table
    table_path = TABLE_DIR / "longitudinal_mini_table.tex"
    generate_latex_table(results, table_path)

    # Print summary
    print(f"\n{'='*60}")
    print("SUMMARY")
    print(f"{'='*60}")
    agg = summary["aggregate"]
    print(f"  Mean commits (6mo):       {agg['mean_commits']:.0f}")
    print(f"  Mean releases (6mo):      {agg['mean_releases']:.1f}")
    print(f"  Mean dep files changed:   {agg['mean_dep_files_changed']:.1f}")
    print(f"  Total deps added:         {agg['total_deps_added']}")
    print(f"  Total deps removed:       {agg['total_deps_removed']}")
    print(f"  Repos with dep changes:   {agg['repos_with_dep_changes']}/{len(results)}")


if __name__ == "__main__":
    main()
