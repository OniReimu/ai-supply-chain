"""Build per-repo evidence JSONL for the H5 extractor-precision annotation.
Each row contains README + topics + file structure + Tier-B extracted signals
(uses_X flags + supporting artifact IDs) so annotators can validate per-class
extractor accuracy.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"
TIER_B_RAW_DIR = DATA_DIR / "tier_b" / "raw_repos_round12_full"
TIER_B_METRICS = DATA_DIR / "tier_b" / "derived_round12_full" / "repo_metrics.jsonl"
GITHUB_CACHE = DATA_DIR / "h1_repo_typing_v1" / "github_cache"
SAMPLE_CSV = DATA_DIR / "h5_extractor_precision" / "sample_30.csv"
OUT_PATH = DATA_DIR / "h5_extractor_precision" / "inputs" / "evidence.jsonl"


def load_metrics() -> dict[str, dict]:
    out: dict[str, dict] = {}
    with TIER_B_METRICS.open() as fh:
        for line in fh:
            d = json.loads(line)
            out[d["full_name"]] = d
    return out


def load_raw(full_name: str) -> dict:
    safe = full_name.replace("/", "__")
    return json.loads((TIER_B_RAW_DIR / f"{safe}.json").read_text(encoding="utf-8"))


def load_cache(full_name: str) -> dict | None:
    safe = full_name.replace("/", "__")
    p = GITHUB_CACHE / f"{safe}.json"
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def build_evidence(full_name: str, stratum: str, metrics: dict, raw: dict, cache: dict | None) -> dict:
    repo_meta = raw["repo"]
    signals = raw["signals"]

    readme_text = (cache.get("readme_text") if cache else "") or ""
    root_files = []
    if cache and cache.get("root_files"):
        for rf in cache["root_files"][:30]:
            mark = "/" if rf.get("type") == "dir" else ""
            root_files.append(f"{rf.get('name', '?')}{mark}")

    docker_files = [fs for fs in raw.get("file_signals", []) if "Dockerfile" in (fs.get("path") or "")]
    workflow_files = [fs.get("path") for fs in raw.get("file_signals", [])
                       if (fs.get("path") or "").startswith(".github/workflows/")]

    return {
        "full_name": full_name,
        "stratum": stratum,
        "description": (repo_meta.get("description") or "")[:300],
        "topics": repo_meta.get("topics", []),
        "stargazers": repo_meta.get("stargazers_count"),
        "primary_language": repo_meta.get("language"),
        "readme_excerpt": readme_text[:2500],
        "root_files": root_files,
        "extracted_signals": {
            "models": {
                "uses_models": bool(metrics.get("uses_models")),
                "model_ids": signals.get("model_ids", [])[:10],
                "model_card_count": metrics.get("model_card_count", 0),
                "linked_model_ids_count": metrics.get("linked_model_ids_count", 0),
            },
            "datasets": {
                "uses_datasets": bool(metrics.get("uses_datasets")),
                "dataset_ids": signals.get("dataset_ids", [])[:10],
                "dataset_card_count": metrics.get("dataset_card_count", 0),
                "evaluation_dataset_ids_count": metrics.get("evaluation_dataset_ids_count", 0),
            },
            "services": {
                "uses_services": bool(metrics.get("uses_services")),
                "service_providers": signals.get("service_providers", [])[:10],
                "service_providers_count": metrics.get("service_providers_count", 0),
            },
            "runtime": {
                "uses_runtime": bool(metrics.get("uses_runtime")),
                "docker_images_count": metrics.get("docker_images_count", 0),
                "dockerfile_paths": [fs.get("path") for fs in docker_files][:5],
                "docker_images": signals.get("docker_images", [])[:5],
            },
            "workflows": {
                "uses_workflows": bool(metrics.get("uses_workflows")),
                "workflow_files_count": metrics.get("workflow_files_count", 0),
                "workflow_files_sample": workflow_files[:5],
            },
        },
    }


def main() -> None:
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    metrics = load_metrics()
    sample: list[tuple[str, str]] = []
    with SAMPLE_CSV.open() as fh:
        for r in csv.DictReader(fh):
            sample.append((r["full_name"], r["stratum"]))

    rows = []
    for full_name, stratum in sample:
        raw = load_raw(full_name)
        cache = load_cache(full_name)
        evidence = build_evidence(full_name, stratum, metrics[full_name], raw, cache)
        rows.append(evidence)

    with OUT_PATH.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")

    print(f"Wrote {OUT_PATH} ({len(rows)} repos)")
    print(f"Coverage: README cache hit {sum(1 for r in rows if r['readme_excerpt']):d}/{len(rows)}, "
          f"root_files hit {sum(1 for r in rows if r['root_files']):d}/{len(rows)}")
    # Per-class extractor flag distribution
    from collections import Counter
    counts = Counter()
    for row in rows:
        for klass in ["models", "datasets", "services", "runtime", "workflows"]:
            flag_key = f"uses_{klass}"
            if row["extracted_signals"][klass][flag_key]:
                counts[klass] += 1
    print(f"Extractor uses_X distribution (n=30): {dict(counts)}")


if __name__ == "__main__":
    main()
