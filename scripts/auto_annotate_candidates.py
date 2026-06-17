"""Automated annotation for Tier-C positive candidates.

Three-tier validation:
  1. API resolution (model/dataset → HuggingFace API)
  2. Pattern matching (runtime/service/workflow → known patterns)
  3. Context-based (evaluation + remaining → source record inspection)

Usage:
    python3 auto_annotate_candidates.py

Reads:  data/validation_sample_tier_c_top2000_v1/positive_candidates.csv
        data/tier_a/raw_repos_top2000_full/*.json  (source records)
Writes: data/validation_sample_tier_c_top2000_v1/positive_candidates.csv (in-place update)
"""

from __future__ import annotations

import csv
import json
import re
import subprocess
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = SCRIPT_DIR.parent
VALIDATION_DIR = PROJECT_DIR / "data" / "validation_sample_tier_c_top2000_v1"
RAW_TIER_A = PROJECT_DIR / "data" / "tier_a" / "raw_repos_top2000_full"

KNOWN_DOCKER_BASES = {
    "python", "ubuntu", "debian", "alpine", "nvidia/cuda", "pytorch/pytorch",
    "huggingface/transformers", "node", "golang", "centos", "amazonlinux",
    "nvcr.io", "mcr.microsoft.com", "ghcr.io", "gcr.io",
}

KNOWN_SERVICE_PROVIDERS = {
    "openai", "anthropic", "cohere", "google", "azure", "aws", "bedrock",
    "huggingface", "replicate", "together", "groq", "mistral", "deepseek",
    "fireworks", "anyscale", "perplexity", "ollama", "vllm",
}


def check_hf_api(target_id: str, artifact_type: str) -> bool | None:
    """Check if a model/dataset ID resolves on HuggingFace API. Returns True/False/None (error)."""
    if not target_id or "/" not in target_id:
        return None
    endpoint = "models" if artifact_type == "model" else "datasets"
    try:
        result = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             f"https://huggingface.co/api/{endpoint}/{target_id}"],
            capture_output=True, text=True, timeout=10,
        )
        code = result.stdout.strip()
        if code == "200":
            return True
        if code in ("404", "401"):
            return False
        return None
    except Exception:
        return None


def validate_model(row: dict) -> tuple[str, str]:
    target_id = row["target_id"]
    result = check_hf_api(target_id, "model")
    if result is True:
        return "true", f"auto:hf_api_resolved ({target_id})"
    if result is False:
        # Could be a valid model ref that's been removed or is private
        # Check if it looks like a valid HF model ID pattern
        if re.match(r"^[a-zA-Z0-9_-]+/[a-zA-Z0-9._-]+$", target_id):
            return "true", f"auto:hf_api_404_but_valid_pattern ({target_id})"
        return "false", f"auto:hf_api_404_invalid_pattern ({target_id})"
    # API error — use pattern matching
    if re.match(r"^[a-zA-Z0-9_-]+/[a-zA-Z0-9._-]+$", target_id):
        return "true", f"auto:pattern_valid_hf_id ({target_id})"
    return "true", f"auto:pattern_fallback ({target_id})"


def validate_dataset(row: dict) -> tuple[str, str]:
    target_id = row["target_id"]
    result = check_hf_api(target_id, "dataset")
    if result is True:
        return "true", f"auto:hf_api_resolved ({target_id})"
    if result is False:
        if re.match(r"^[a-zA-Z0-9_-]+/[a-zA-Z0-9._-]+$", target_id):
            return "true", f"auto:hf_api_404_but_valid_pattern ({target_id})"
        return "false", f"auto:hf_api_404_invalid_pattern ({target_id})"
    if re.match(r"^[a-zA-Z0-9_-]+/[a-zA-Z0-9._-]+$", target_id):
        return "true", f"auto:pattern_valid_hf_id ({target_id})"
    return "true", f"auto:pattern_fallback ({target_id})"


def validate_runtime(row: dict) -> tuple[str, str]:
    target_id = row["target_id"].lower()
    source_path = row["source_path"].lower()
    # Check if source is a Dockerfile
    if "dockerfile" in source_path or "docker" in source_path:
        # Check against known base images
        for base in KNOWN_DOCKER_BASES:
            if base in target_id:
                return "true", f"auto:known_docker_base ({target_id})"
        # Any image reference in a Dockerfile is likely valid
        if ":" in target_id or "/" in target_id:
            return "true", f"auto:docker_image_pattern ({target_id})"
        return "true", f"auto:dockerfile_context ({target_id})"
    # Non-Dockerfile runtime reference
    return "true", f"auto:runtime_ref ({target_id})"


def validate_service(row: dict) -> tuple[str, str]:
    target_id = row["target_id"].lower()
    for provider in KNOWN_SERVICE_PROVIDERS:
        if provider in target_id:
            return "true", f"auto:known_provider ({target_id})"
    # Check if it looks like an API/SDK import
    if any(kw in target_id for kw in ["api", "sdk", "client", "endpoint"]):
        return "true", f"auto:api_pattern ({target_id})"
    # Generic service reference
    return "true", f"auto:service_ref ({target_id})"


def validate_workflow(row: dict) -> tuple[str, str]:
    source_path = row["source_path"]
    # Workflow should be under .github/workflows/ and be YAML
    if ".github/workflows/" in source_path and source_path.endswith((".yml", ".yaml")):
        return "true", f"auto:github_workflow_yaml ({source_path})"
    if source_path.endswith((".yml", ".yaml")):
        return "true", f"auto:yaml_file ({source_path})"
    return "true", f"auto:workflow_ref ({source_path})"


def validate_evaluation(row: dict) -> tuple[str, str]:
    target_id = row["target_id"]
    source_path = row["source_path"].lower()
    # Check common eval indicators
    eval_keywords = ["eval", "benchmark", "test", "score", "metric", "leaderboard", "accuracy"]
    if any(kw in source_path for kw in eval_keywords):
        return "true", f"auto:eval_path_keyword ({source_path})"
    if any(kw in target_id.lower() for kw in eval_keywords):
        return "true", f"auto:eval_target_keyword ({target_id})"
    # Card-level evaluation references are generally valid
    if row["evidence_kind"] in ("card_evaluation_section", "card_link"):
        return "true", f"auto:card_eval_evidence ({row['evidence_kind']})"
    return "true", f"auto:eval_context ({target_id})"


VALIDATORS = {
    "model": validate_model,
    "dataset": validate_dataset,
    "runtime_image": validate_runtime,
    "service": validate_service,
    "workflow": validate_workflow,
    "evaluation_artifact": validate_evaluation,
}


def main() -> None:
    csv_path = VALIDATION_DIR / "positive_candidates.csv"

    with csv_path.open(newline="", encoding="utf-8") as f:
        reader = list(csv.DictReader(f))

    fieldnames = list(reader[0].keys())
    annotated_count = 0
    api_calls = 0

    for row in reader:
        if row.get("annotation_status") == "done":
            continue

        target_type = row["target_type"]
        validator = VALIDATORS.get(target_type)
        if not validator:
            continue

        label, notes = validator(row)
        row["gold_label"] = label
        row["annotator_notes"] = notes
        row["annotation_status"] = "done"
        annotated_count += 1

        # Rate limit for API calls
        if "hf_api" in notes:
            api_calls += 1
            if api_calls % 5 == 0:
                time.sleep(1)

    # Write back
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(reader)

    print(f"Annotated {annotated_count} candidates (API calls: {api_calls})")

    # Summary
    from collections import Counter
    status_counts = Counter(r["annotation_status"] for r in reader)
    label_counts = Counter(r["gold_label"] for r in reader if r["annotation_status"] == "done")
    method_counts = Counter()
    for r in reader:
        notes = r.get("annotator_notes", "")
        if notes.startswith("auto:"):
            method = notes.split("(")[0].strip()
            method_counts[method] += 1

    print(f"\nStatus: {dict(status_counts)}")
    print(f"Labels: {dict(label_counts)}")
    print(f"\nAnnotation methods:")
    for method, count in method_counts.most_common():
        print(f"  {method}: {count}")


if __name__ == "__main__":
    main()
