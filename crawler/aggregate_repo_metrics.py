#!/usr/bin/env python3
"""Aggregate repository-level AI supply chain collection outputs."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
from typing import Any


ARTIFACT_TYPES = ("packages", "models", "datasets", "services", "runtime", "workflows", "cards")
BEHAVIORAL_ARTIFACT_TYPES = ("models", "datasets", "services", "cards")
VALIDATION_TARGET_TYPES = {
    "model",
    "dataset",
    "service",
    "runtime_image",
    "workflow",
    "evaluation_artifact",
}
REPO_SIGNAL_EDGE_SPECS = {
    "requirements_packages": ("depends_on_package", "package"),
    "pyproject_packages": ("depends_on_package", "package"),
    "model_ids": ("references_model", "model"),
    "dataset_ids": ("references_dataset", "dataset"),
    "service_providers": ("references_service", "service"),
    "docker_images": ("executes_in_runtime", "runtime_image"),
    "workflow_files": ("uses_workflow", "workflow"),
    "evaluation_artifacts": ("references_evaluation_artifact", "evaluation_artifact"),
}
CARD_ANALYSIS_EDGE_SPECS = {
    "linked_model_ids": ("links_to_model", "model"),
    "linked_dataset_ids": ("links_to_dataset", "dataset"),
    "training_dataset_ids": ("trained_on_dataset", "dataset"),
    "evaluation_dataset_ids": ("evaluated_on_dataset", "dataset"),
    "other_dataset_ids": ("links_to_dataset", "dataset"),
    "linked_space_ids": ("links_to_space", "space"),
    "linked_collection_ids": ("links_to_collection", "collection"),
    "task_slugs": ("declares_task", "task"),
    "hf_paper_ids": ("links_to_hf_paper", "hf_paper"),
    "github_repo_ids": ("links_to_github_repo", "github_repo"),
    "arxiv_ids": ("links_to_arxiv_paper", "arxiv_paper"),
}


def load_repo_records(input_dir: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for path in sorted(input_dir.glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, dict) and "repo" in payload and "signals" in payload:
            payload["_source_path"] = str(path)
            records.append(payload)
    return records


def mean(values: list[float]) -> float:
    if not values:
        return 0.0
    return sum(values) / len(values)


def as_bool_count(value: bool) -> int:
    return 1 if value else 0


def card_completeness(card: dict[str, Any]) -> float:
    analysis = card.get("analysis", {})
    checks = [
        analysis.get("has_training_section", False),
        analysis.get("has_evaluation_section", False),
        analysis.get("has_limitations_section", False),
        analysis.get("has_intended_use_section", False),
    ]
    return sum(as_bool_count(check) for check in checks) / len(checks)


def extract_repo_metrics(record: dict[str, Any]) -> dict[str, Any]:
    repo = record.get("repo", {})
    signals = record.get("signals", {})
    hf = record.get("hf_enrichment", {})

    requirements_packages = signals.get("requirements_packages", [])
    pyproject_packages = signals.get("pyproject_packages", [])
    model_ids = signals.get("model_ids", [])
    dataset_ids = signals.get("dataset_ids", [])
    service_providers = signals.get("service_providers", [])
    docker_images = signals.get("docker_images", [])
    workflow_files = signals.get("workflow_files", [])
    model_cards = hf.get("model_cards", [])
    dataset_cards = hf.get("dataset_cards", [])
    all_cards = model_cards + dataset_cards
    card_summary = hf.get("card_summary", {})
    dependency_edges = record.get("dependency_edges", {})
    dependency_graph_summary = record.get("dependency_graph_summary", {})

    artifact_presence = {
        "packages": bool(requirements_packages or pyproject_packages),
        "models": bool(model_ids),
        "datasets": bool(dataset_ids),
        "services": bool(service_providers),
        "runtime": bool(docker_images),
        "workflows": bool(workflow_files),
        "cards": bool(all_cards),
    }
    package_only_presence = {"packages": artifact_presence["packages"]}
    missed_artifact_types = [
        artifact_type for artifact_type in ARTIFACT_TYPES if artifact_type != "packages" and artifact_presence[artifact_type]
    ]
    missed_behavioral_artifact_types = [
        artifact_type for artifact_type in BEHAVIORAL_ARTIFACT_TYPES if artifact_presence[artifact_type]
    ]

    card_completeness_scores = [card_completeness(card) for card in all_cards]
    accessible_cards = [card for card in all_cards if card.get("analysis", {}).get("accessible")]

    return {
        "full_name": repo.get("full_name"),
        "html_url": repo.get("html_url"),
        "language": repo.get("language"),
        "topics": repo.get("topics", []),
        "stargazers_count": repo.get("stargazers_count", 0),
        "model_ids": model_ids,
        "dataset_ids": dataset_ids,
        "service_providers": service_providers,
        "files_scanned_count": len(record.get("files_scanned", [])),
        "file_signal_records_count": len(record.get("file_signals", [])),
        "requirements_packages_count": len(requirements_packages),
        "pyproject_packages_count": len(pyproject_packages),
        "package_dependency_count": len(set(requirements_packages) | set(pyproject_packages)),
        "python_imports_count": len(signals.get("python_imports", [])),
        "model_ids_count": len(model_ids),
        "dataset_ids_count": len(dataset_ids),
        "service_providers_count": len(service_providers),
        "docker_images_count": len(docker_images),
        "workflow_files_count": len(workflow_files),
        "artifact_type_diversity": sum(1 for present in artifact_presence.values() if present),
        "package_only_artifact_type_count": sum(1 for present in package_only_presence.values() if present),
        "artifact_aware_non_package_type_count": len(missed_artifact_types),
        "behavioral_artifact_type_count": len(missed_behavioral_artifact_types),
        "uses_packages": artifact_presence["packages"],
        "uses_models": artifact_presence["models"],
        "uses_datasets": artifact_presence["datasets"],
        "uses_services": artifact_presence["services"],
        "uses_runtime": artifact_presence["runtime"],
        "uses_workflows": artifact_presence["workflows"],
        "uses_cards": artifact_presence["cards"],
        "package_only_blind_spot": bool(missed_artifact_types),
        "package_only_behavioral_blind_spot": bool(missed_behavioral_artifact_types),
        "package_only_missed_artifact_types": missed_artifact_types,
        "package_only_missed_behavioral_artifact_types": missed_behavioral_artifact_types,
        "package_only_vs_artifact_aware_delta": sum(1 for present in artifact_presence.values() if present)
        - sum(1 for present in package_only_presence.values() if present),
        "collection_source_scan_mode": record.get("collection_config", {}).get("source_scan_mode"),
        "collection_hf_enrichment_mode": record.get("collection_config", {}).get("hf_enrichment_mode"),
        "docker_latest_tag_count": sum(1 for image in docker_images if image.endswith(":latest")),
        "repository_dependency_edge_count": len(dependency_edges.get("repository_edges", [])),
        "artifact_card_edge_count": len(dependency_edges.get("artifact_card_edges", [])),
        "dependency_evidence_count": len(record.get("dependency_evidence", [])),
        "repository_edge_relation_count": len(
            dependency_graph_summary.get("repository_edge_relations", {})
        ),
        "artifact_card_edge_relation_count": len(
            dependency_graph_summary.get("artifact_card_edge_relations", {})
        ),
        "model_card_count": len(model_cards),
        "dataset_card_count": len(dataset_cards),
        "accessible_card_count": len(accessible_cards),
        "inaccessible_card_count": len(all_cards) - len(accessible_cards),
        "card_completeness_mean": round(mean(card_completeness_scores), 4),
        "cards_with_training_section_count": sum(
            as_bool_count(card.get("analysis", {}).get("has_training_section", False)) for card in all_cards
        ),
        "cards_with_evaluation_section_count": sum(
            as_bool_count(card.get("analysis", {}).get("has_evaluation_section", False)) for card in all_cards
        ),
        "cards_with_limitations_section_count": sum(
            as_bool_count(card.get("analysis", {}).get("has_limitations_section", False)) for card in all_cards
        ),
        "cards_with_intended_use_section_count": sum(
            as_bool_count(card.get("analysis", {}).get("has_intended_use_section", False)) for card in all_cards
        ),
        "task_slug_count": len(card_summary.get("task_slugs", [])),
        "linked_model_ids_count": len(card_summary.get("linked_model_ids", [])),
        "linked_dataset_ids_count": len(card_summary.get("linked_dataset_ids", [])),
        "training_dataset_ids_count": len(card_summary.get("training_dataset_ids", [])),
        "evaluation_dataset_ids_count": len(card_summary.get("evaluation_dataset_ids", [])),
        "other_dataset_ids_count": len(card_summary.get("other_dataset_ids", [])),
        "linked_space_ids_count": len(card_summary.get("linked_space_ids", [])),
        "linked_collection_ids_count": len(card_summary.get("linked_collection_ids", [])),
        "linked_github_repo_ids_count": len(card_summary.get("github_repo_ids", [])),
        "linked_arxiv_ids_count": len(card_summary.get("arxiv_ids", [])),
    }


def build_validation_file_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    repo = record.get("repo", {})
    rows: list[dict[str, Any]] = []
    for entry in record.get("file_signals", []):
        signals = entry.get("signals", {})
        signal_flags = {
            "has_requirements_packages": bool(signals.get("requirements_packages")),
            "has_pyproject_packages": bool(signals.get("pyproject_packages")),
            "has_model_ids": bool(signals.get("model_ids")),
            "has_dataset_ids": bool(signals.get("dataset_ids")),
            "has_service_providers": bool(signals.get("service_providers")),
            "has_docker_images": bool(signals.get("docker_images")),
            "has_workflow_files": bool(signals.get("workflow_files")),
            "has_evaluation_artifacts": bool(signals.get("evaluation_artifacts")),
        }
        rows.append(
            {
                "repo_full_name": repo.get("full_name"),
                "source_path": entry.get("path"),
                "source_kind": entry.get("kind"),
                "artifact_signal_types": sorted(
                    [
                        name.removeprefix("has_")
                        for name, present in signal_flags.items()
                        if present
                    ]
                ),
                "signal_type_count": sum(as_bool_count(present) for present in signal_flags.values()),
                **signal_flags,
                "source_record_path": record.get("_source_path"),
                "annotation_status": "unlabeled",
            }
        )
    return rows


def build_validation_candidate_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    repo = record.get("repo", {})
    rows: list[dict[str, Any]] = []
    evidence_rows = record.get("dependency_evidence", [])
    if not evidence_rows:
        evidence_rows = synthesize_repository_evidence_rows(record)
    for evidence in evidence_rows:
        if evidence.get("target_type") not in VALIDATION_TARGET_TYPES:
            continue
        rows.append(
            {
                "repo_full_name": repo.get("full_name"),
                "source_path": evidence.get("source_id"),
                "source_kind": evidence.get("source_kind"),
                "relation": evidence.get("relation"),
                "target_type": evidence.get("target_type"),
                "target_id": evidence.get("target_id"),
                "evidence_field": evidence.get("evidence_field"),
                "evidence_kind": evidence.get("evidence_kind"),
                "collection_source_scan_mode": record.get("collection_config", {}).get("source_scan_mode"),
                "collection_hf_enrichment_mode": record.get("collection_config", {}).get("hf_enrichment_mode"),
                "source_record_path": record.get("_source_path"),
                "gold_label": None,
                "gold_target_id": None,
                "annotator_notes": "",
                "annotation_status": "unlabeled",
            }
        )
    return rows


def synthesize_repository_evidence_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    repo = record.get("repo", {})
    signals = record.get("signals", {})
    rows: list[dict[str, Any]] = []
    for field, (relation, target_type) in REPO_SIGNAL_EDGE_SPECS.items():
        for target_id in signals.get(field, []):
            rows.append(
                {
                    "scope": "repository",
                    "repo_full_name": repo.get("full_name"),
                    "source_type": "repo",
                    "source_id": None,
                    "source_kind": "repo",
                    "relation": relation,
                    "target_type": target_type,
                    "target_id": target_id,
                    "evidence_field": field,
                    "evidence_kind": "synthesized_from_merged_signals",
                }
            )
    return rows


def synthesize_repository_edge_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    repo = record.get("repo", {})
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for evidence in synthesize_repository_evidence_rows(record):
        key = (evidence["relation"], evidence["target_type"], evidence["target_id"])
        if key not in grouped:
            grouped[key] = {
                "scope": "repository",
                "repo_full_name": repo.get("full_name"),
                "source_type": "repo",
                "source_id": repo.get("full_name"),
                "relation": evidence["relation"],
                "target_type": evidence["target_type"],
                "target_id": evidence["target_id"],
                "evidence_count": 1,
                "evidence_paths": [],
                "source_kinds": ["repo"],
                "evidence_fields": [evidence["evidence_field"]],
                "synthesized": True,
            }
    return sorted(grouped.values(), key=lambda item: (item["relation"], item["target_type"], item["target_id"]))


def synthesize_artifact_card_edge_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    repo = record.get("repo", {})
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    hf = record.get("hf_enrichment", {})
    for bucket_name in ("model_cards", "dataset_cards"):
        for card in hf.get(bucket_name, []):
            analysis = card.get("analysis", {})
            source_type = analysis.get("artifact_type") or ("model" if bucket_name == "model_cards" else "dataset")
            source_id = card.get("id")
            if not source_id:
                continue
            for field, (relation, target_type) in CARD_ANALYSIS_EDGE_SPECS.items():
                for target_id in analysis.get(field, []):
                    key = (source_type, source_id, relation, target_type, target_id)
                    if key in seen:
                        continue
                    seen.add(key)
                    rows.append(
                        {
                            "scope": "artifact_card",
                            "repo_full_name": repo.get("full_name"),
                            "source_type": source_type,
                            "source_id": source_id,
                            "relation": relation,
                            "target_type": target_type,
                            "target_id": target_id,
                            "evidence_field": field,
                            "source_url": card.get("url"),
                            "synthesized": True,
                        }
                    )
    return sorted(rows, key=lambda item: (item["source_type"], item["source_id"], item["relation"], item["target_type"], item["target_id"]))


def build_repository_edge_rows(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for record in records:
        edge_rows = record.get("dependency_edges", {}).get("repository_edges", [])
        if not edge_rows:
            edge_rows = synthesize_repository_edge_rows(record)
        for edge in edge_rows:
            rows.append(edge)
    return rows


def build_artifact_card_edge_rows(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for record in records:
        edge_rows = record.get("dependency_edges", {}).get("artifact_card_edges", [])
        if not edge_rows:
            edge_rows = synthesize_artifact_card_edge_rows(record)
        for edge in edge_rows:
            rows.append(edge)
    return rows


def build_baseline_comparison(repo_metrics: list[dict[str, Any]]) -> dict[str, Any]:
    missed_artifact_counter: Counter[str] = Counter()
    missed_behavioral_counter: Counter[str] = Counter()
    for metric in repo_metrics:
        missed_artifact_counter.update(metric.get("package_only_missed_artifact_types", []))
        missed_behavioral_counter.update(metric.get("package_only_missed_behavioral_artifact_types", []))

    top_blind_spot_repos = sorted(
        [
            {
                "full_name": metric.get("full_name"),
                "artifact_aware_non_package_type_count": metric.get("artifact_aware_non_package_type_count", 0),
                "behavioral_artifact_type_count": metric.get("behavioral_artifact_type_count", 0),
                "package_only_missed_artifact_types": metric.get("package_only_missed_artifact_types", []),
            }
            for metric in repo_metrics
        ],
        key=lambda item: (
            -item["artifact_aware_non_package_type_count"],
            -item["behavioral_artifact_type_count"],
            item["full_name"] or "",
        ),
    )[:15]

    return {
        "repo_count": len(repo_metrics),
        "repos_with_packages": sum(as_bool_count(metric.get("uses_packages", False)) for metric in repo_metrics),
        "repos_with_package_only_blind_spot": sum(
            as_bool_count(metric.get("package_only_blind_spot", False)) for metric in repo_metrics
        ),
        "repos_with_behavioral_blind_spot": sum(
            as_bool_count(metric.get("package_only_behavioral_blind_spot", False)) for metric in repo_metrics
        ),
        "package_only_blind_spot_ratio": round(
            mean([as_bool_count(metric.get("package_only_blind_spot", False)) for metric in repo_metrics]),
            4,
        ),
        "package_only_behavioral_blind_spot_ratio": round(
            mean([as_bool_count(metric.get("package_only_behavioral_blind_spot", False)) for metric in repo_metrics]),
            4,
        ),
        "mean_artifact_aware_non_package_type_count": round(
            mean([metric.get("artifact_aware_non_package_type_count", 0) for metric in repo_metrics]),
            4,
        ),
        "mean_behavioral_artifact_type_count": round(
            mean([metric.get("behavioral_artifact_type_count", 0) for metric in repo_metrics]),
            4,
        ),
        "mean_package_only_vs_artifact_aware_delta": round(
            mean([metric.get("package_only_vs_artifact_aware_delta", 0) for metric in repo_metrics]),
            4,
        ),
        "missed_artifact_type_frequency": missed_artifact_counter.most_common(),
        "missed_behavioral_artifact_type_frequency": missed_behavioral_counter.most_common(),
        "top_blind_spot_repos": top_blind_spot_repos,
    }


def build_card_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    repo_name = record.get("repo", {}).get("full_name")
    rows: list[dict[str, Any]] = []
    for bucket_name in ("model_cards", "dataset_cards"):
        for card in record.get("hf_enrichment", {}).get(bucket_name, []):
            analysis = card.get("analysis", {})
            rows.append(
                {
                    "repo_full_name": repo_name,
                    "card_bucket": bucket_name,
                    "artifact_id": card.get("id"),
                    "url": card.get("url"),
                    "accessible": analysis.get("accessible"),
                    "status_code": analysis.get("status_code"),
                    "title": analysis.get("title"),
                    "task_slugs": analysis.get("task_slugs", []),
                    "linked_model_ids": analysis.get("linked_model_ids", []),
                    "linked_dataset_ids": analysis.get("linked_dataset_ids", []),
                    "training_dataset_ids": analysis.get("training_dataset_ids", []),
                    "evaluation_dataset_ids": analysis.get("evaluation_dataset_ids", []),
                    "other_dataset_ids": analysis.get("other_dataset_ids", []),
                    "dataset_link_roles": analysis.get("dataset_link_roles", {}),
                    "linked_space_ids": analysis.get("linked_space_ids", []),
                    "linked_collection_ids": analysis.get("linked_collection_ids", []),
                    "github_repo_ids": analysis.get("github_repo_ids", []),
                    "arxiv_ids": analysis.get("arxiv_ids", []),
                    "downloads_last_month": analysis.get("downloads_last_month"),
                    "model_size_text": analysis.get("model_size_text"),
                    "tensor_type_text": analysis.get("tensor_type_text"),
                    "has_training_section": analysis.get("has_training_section"),
                    "has_evaluation_section": analysis.get("has_evaluation_section"),
                    "has_limitations_section": analysis.get("has_limitations_section"),
                    "has_intended_use_section": analysis.get("has_intended_use_section"),
                    "card_completeness": round(card_completeness(card), 4),
                }
            )
    return rows


def build_summary(repo_metrics: list[dict[str, Any]], card_rows: list[dict[str, Any]]) -> dict[str, Any]:
    task_counter: Counter[str] = Counter()
    model_counter: Counter[str] = Counter()
    dataset_counter: Counter[str] = Counter()
    training_dataset_counter: Counter[str] = Counter()
    evaluation_dataset_counter: Counter[str] = Counter()
    other_dataset_counter: Counter[str] = Counter()
    space_counter: Counter[str] = Counter()
    collection_counter: Counter[str] = Counter()
    service_counter: Counter[str] = Counter()
    arxiv_counter: Counter[str] = Counter()

    for row in card_rows:
        task_counter.update(row.get("task_slugs", []))
        model_counter.update(row.get("linked_model_ids", []))
        dataset_counter.update(row.get("linked_dataset_ids", []))
        training_dataset_counter.update(row.get("training_dataset_ids", []))
        evaluation_dataset_counter.update(row.get("evaluation_dataset_ids", []))
        other_dataset_counter.update(row.get("other_dataset_ids", []))
        space_counter.update(row.get("linked_space_ids", []))
        collection_counter.update(row.get("linked_collection_ids", []))
        arxiv_counter.update(row.get("arxiv_ids", []))

    for metric in repo_metrics:
        service_counter.update(metric.get("service_providers", []))

    artifact_diversities = [metric["artifact_type_diversity"] for metric in repo_metrics]
    card_completeness_scores = [row["card_completeness"] for row in card_rows]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "repo_count": len(repo_metrics),
        "card_count": len(card_rows),
        "repos_using_models": sum(as_bool_count(metric["uses_models"]) for metric in repo_metrics),
        "repos_using_datasets": sum(as_bool_count(metric["uses_datasets"]) for metric in repo_metrics),
        "repos_using_services": sum(as_bool_count(metric["uses_services"]) for metric in repo_metrics),
        "repos_using_runtime": sum(as_bool_count(metric["uses_runtime"]) for metric in repo_metrics),
        "repos_using_workflows": sum(as_bool_count(metric["uses_workflows"]) for metric in repo_metrics),
        "repos_with_cards": sum(as_bool_count(metric["uses_cards"]) for metric in repo_metrics),
        "mean_artifact_type_diversity": round(mean(artifact_diversities), 4),
        "median_artifact_type_diversity": median(artifact_diversities) if artifact_diversities else 0,
        "mean_files_scanned_count": round(mean([metric["files_scanned_count"] for metric in repo_metrics]), 4),
        "mean_repository_dependency_edge_count": round(
            mean([metric["repository_dependency_edge_count"] for metric in repo_metrics]),
            4,
        ),
        "mean_artifact_card_edge_count": round(
            mean([metric["artifact_card_edge_count"] for metric in repo_metrics]),
            4,
        ),
        "mean_dependency_evidence_count": round(
            mean([metric["dependency_evidence_count"] for metric in repo_metrics]),
            4,
        ),
        "mean_model_ids_count": round(mean([metric["model_ids_count"] for metric in repo_metrics]), 4),
        "mean_dataset_ids_count": round(mean([metric["dataset_ids_count"] for metric in repo_metrics]), 4),
        "mean_service_providers_count": round(mean([metric["service_providers_count"] for metric in repo_metrics]), 4),
        "mean_card_completeness": round(mean(card_completeness_scores), 4),
        "accessible_card_ratio": round(
            mean([as_bool_count(row.get("accessible", False)) for row in card_rows]),
            4,
        ),
        "cards_with_evaluation_section_ratio": round(
            mean([as_bool_count(row.get("has_evaluation_section", False)) for row in card_rows]),
            4,
        ),
        "cards_with_limitations_section_ratio": round(
            mean([as_bool_count(row.get("has_limitations_section", False)) for row in card_rows]),
            4,
        ),
        "top_task_slugs": task_counter.most_common(10),
        "top_linked_model_ids": model_counter.most_common(10),
        "top_linked_dataset_ids": dataset_counter.most_common(10),
        "top_training_dataset_ids": training_dataset_counter.most_common(10),
        "top_evaluation_dataset_ids": evaluation_dataset_counter.most_common(10),
        "top_other_dataset_ids": other_dataset_counter.most_common(10),
        "top_linked_space_ids": space_counter.most_common(10),
        "top_linked_collection_ids": collection_counter.most_common(10),
        "top_service_providers": service_counter.most_common(10),
        "top_arxiv_ids": arxiv_counter.most_common(10),
    }


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Aggregate ai_supply_chain repo outputs")
    parser.add_argument(
        "--input-dir",
        default="ai_supply_chain/data/raw/repos",
        help="Directory containing repository JSON outputs",
    )
    parser.add_argument(
        "--output-dir",
        default="ai_supply_chain/data/derived",
        help="Directory for aggregated outputs",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)

    records = load_repo_records(input_dir)
    repo_metrics = [extract_repo_metrics(record) for record in records]
    card_rows = [row for record in records for row in build_card_rows(record)]
    validation_file_rows = [row for record in records for row in build_validation_file_rows(record)]
    validation_candidate_rows = [row for record in records for row in build_validation_candidate_rows(record)]
    repository_edge_rows = build_repository_edge_rows(records)
    artifact_card_edge_rows = build_artifact_card_edge_rows(records)
    summary = build_summary(repo_metrics, card_rows)
    baseline_comparison = build_baseline_comparison(repo_metrics)

    write_json(output_dir / "summary.json", summary)
    write_json(output_dir / "baseline_comparison.json", baseline_comparison)
    write_jsonl(output_dir / "repo_metrics.jsonl", repo_metrics)
    write_jsonl(output_dir / "card_metrics.jsonl", card_rows)
    write_jsonl(output_dir / "validation_file_rows.jsonl", validation_file_rows)
    write_jsonl(output_dir / "validation_candidates.jsonl", validation_candidate_rows)
    write_jsonl(output_dir / "repository_edges.jsonl", repository_edge_rows)
    write_jsonl(output_dir / "artifact_card_edges.jsonl", artifact_card_edge_rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
