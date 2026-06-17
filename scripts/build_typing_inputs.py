#!/usr/bin/env python3
"""
Merge Tier B metrics + raw extraction + fetched GitHub cache (README + root listing)
into per-repo classification payloads for H1 repo-typing.

v2 (2026-04-21 post-codex-review): FAIL 12 fix — atomic writes via os.replace.

Output:
  data/repo_typing_v1/inputs_full_1000.jsonl  (one JSON per repo)
  data/repo_typing_v1/batches/batch_{N:02d}.jsonl  (10 batches of ~100 repos each)

Usage:
    python3 scripts/build_typing_inputs.py
"""

import json
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TIER_B_METRICS = PROJECT_ROOT / "data" / "tier_b" / "derived_round12_full" / "repo_metrics.jsonl"
TIER_B_RAW_DIR = PROJECT_ROOT / "data" / "tier_b" / "raw_repos_round12_full"
GH_CACHE_DIR = PROJECT_ROOT / "data" / "h1_repo_typing_v1" / "github_cache"
OUT_DIR = PROJECT_ROOT / "data" / "h1_repo_typing_v1"
BATCH_DIR = OUT_DIR / "batches"

TRAINING_SCRIPT_NAMES = {"train.py", "finetune.py", "pretrain.py", "rlhf.py", "sft.py", "dpo.py"}
APP_SCRIPT_NAMES = {"main.py", "app.py", "server.py", "chat.py", "demo.py", "cli.py"}


def fn_to_key(full_name: str) -> str:
    return full_name.replace("/", "__")


def load_raw(full_name):
    p = TIER_B_RAW_DIR / f"{fn_to_key(full_name)}.json"
    if p.exists():
        with open(p) as f:
            return json.load(f)
    return None


def load_gh_cache(full_name):
    p = GH_CACHE_DIR / f"{fn_to_key(full_name)}.json"
    if p.exists():
        with open(p) as f:
            return json.load(f)
    return None


def build_payload(metrics, raw, gh):
    full_name = metrics["full_name"]
    repo = (raw or {}).get("repo", {})

    readme_text = (gh or {}).get("readme_text", "") or ""
    readme_excerpt = readme_text[:3000] if readme_text else "(README unavailable)"

    root_files = (gh or {}).get("root_files") or []
    root_names = [f.get("name", "") for f in root_files if f.get("type") == "file"]
    root_dirs = [f.get("name", "") for f in root_files if f.get("type") == "dir"]

    # Combine signals from existing file_signals + fetched root listing
    existing_paths = [fs.get("path", "") for fs in (raw or {}).get("file_signals", [])]
    all_paths = list(set(existing_paths + root_names))

    has_training = any(name in TRAINING_SCRIPT_NAMES for name in root_names) or any(
        p.endswith("/" + s) or p == s for p in existing_paths for s in TRAINING_SCRIPT_NAMES
    )
    has_app = any(name in APP_SCRIPT_NAMES for name in root_names) or any(
        p.endswith("/" + s) or p == s for p in existing_paths for s in APP_SCRIPT_NAMES
    )
    has_pyproject = "pyproject.toml" in root_names
    has_setup = "setup.py" in root_names
    has_dockerfile = "Dockerfile" in root_names or any(
        name.startswith("Dockerfile") for name in root_names
    )

    # Keep top 15 file-layout signals (prefer root, add interesting workflow paths)
    top_files = []
    for name in root_names[:15]:
        top_files.append(name)
    for d in root_dirs[:5]:
        top_files.append(d + "/")
    top_files = top_files[:15]

    return {
        "full_name": full_name,
        "description": repo.get("description") or "",
        "topics": (repo.get("topics") or [])[:20],
        "stargazers_count": repo.get("stargazers_count", metrics.get("stargazers_count", 0)),
        "readme_excerpt": readme_excerpt,
        "model_ids_count": metrics.get("model_ids_count", 0),
        "dataset_ids_count": metrics.get("dataset_ids_count", 0),
        "service_providers_count": metrics.get("service_providers_count", 0),
        "workflow_files_count": metrics.get("workflow_files_count", 0),
        "package_dependency_count": metrics.get("package_dependency_count", 0),
        "docker_images_count": metrics.get("docker_images_count", 0),
        "python_imports_count": metrics.get("python_imports_count", 0),
        "top_file_names": top_files,
        "has_pyproject": has_pyproject,
        "has_setup_py": has_setup,
        "has_dockerfile": has_dockerfile,
        "has_training_scripts": has_training,
        "has_app_scripts": has_app,
        "_meta": {
            "has_readme": bool(readme_text),
            "readme_len": len(readme_text),
            "has_root_listing": bool(root_files),
            "root_file_count": len(root_names),
            "root_dir_count": len(root_dirs),
        },
    }


def atomic_write_jsonl(path, records):
    """FAIL 12 fix: write tmp + os.replace so interruption doesn't corrupt previous good output."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def main():
    BATCH_DIR.mkdir(parents=True, exist_ok=True)

    # Read all Tier B metrics
    repos = []
    with open(TIER_B_METRICS) as f:
        for line in f:
            repos.append(json.loads(line))

    # Sort by full_name for deterministic batch order
    repos.sort(key=lambda r: r["full_name"])

    payloads = []
    missing_readme = 0
    missing_root = 0

    for r in repos:
        raw = load_raw(r["full_name"])
        gh = load_gh_cache(r["full_name"])
        payload = build_payload(r, raw, gh)
        payloads.append(payload)
        if not payload["_meta"]["has_readme"]:
            missing_readme += 1
        if not payload["_meta"]["has_root_listing"]:
            missing_root += 1

    out_path = OUT_DIR / "inputs_full_1000.jsonl"
    atomic_write_jsonl(out_path, payloads)

    # Split into 10 batches for parallel subagents
    n_batches = 10
    batch_size = (len(payloads) + n_batches - 1) // n_batches
    for i in range(n_batches):
        batch = payloads[i * batch_size : (i + 1) * batch_size]
        if not batch:
            continue
        atomic_write_jsonl(BATCH_DIR / f"batch_{i:02d}.jsonl", batch)

    print(f"Total repos: {len(repos)}")
    print(f"Payloads written: {len(payloads)} -> {out_path}")
    print(f"Missing README: {missing_readme}")
    print(f"Missing root listing: {missing_root}")
    print(f"Batches: {n_batches} x ~{batch_size} at {BATCH_DIR}")


if __name__ == "__main__":
    main()
