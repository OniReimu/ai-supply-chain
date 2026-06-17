#!/usr/bin/env python3
"""Score manually annotated validation artifacts for ai_supply_chain."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


MISSED_FIELDS = [
    "missed_models",
    "missed_datasets",
    "missed_services",
    "missed_runtime",
    "missed_workflows",
    "missed_evaluation_artifacts",
]


def load_rows(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    if path.suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            return list(csv.DictReader(handle))
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def normalize_label(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text:
        return None
    if text in {"true", "t", "1", "yes", "y"}:
        return "true"
    if text in {"false", "f", "0", "no", "n"}:
        return "false"
    return None


def split_semicolon_values(value: Any) -> list[str]:
    if value is None:
        return []
    text = str(value).strip()
    if not text:
        return []
    return [part.strip() for part in text.split(";") if part.strip()]


def score_positive_candidates(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_type: dict[str, Counter[str]] = defaultdict(Counter)
    total_counter: Counter[str] = Counter()
    corrected_target_count = 0
    for row in rows:
        target_type = row.get("target_type", "unknown")
        label = normalize_label(row.get("gold_label"))
        if label is None:
            total_counter["unlabeled"] += 1
            by_type[target_type]["unlabeled"] += 1
            continue
        total_counter[label] += 1
        by_type[target_type][label] += 1
        if str(row.get("gold_target_id", "")).strip():
            corrected_target_count += 1

    by_type_summary: dict[str, Any] = {}
    for target_type, counter in sorted(by_type.items()):
        positives = counter.get("true", 0)
        negatives = counter.get("false", 0)
        labeled = positives + negatives
        by_type_summary[target_type] = {
            "true": positives,
            "false": negatives,
            "unlabeled": counter.get("unlabeled", 0),
            "labeled": labeled,
            "precision": round(positives / labeled, 4) if labeled else None,
        }

    labeled_total = total_counter.get("true", 0) + total_counter.get("false", 0)
    return {
        "row_count": len(rows),
        "labeled_count": labeled_total,
        "unlabeled_count": total_counter.get("unlabeled", 0),
        "true_count": total_counter.get("true", 0),
        "false_count": total_counter.get("false", 0),
        "overall_precision": round(total_counter.get("true", 0) / labeled_total, 4) if labeled_total else None,
        "corrected_target_count": corrected_target_count,
        "by_target_type": by_type_summary,
    }


def score_file_slices(rows: list[dict[str, Any]]) -> dict[str, Any]:
    reviewed_count = 0
    missed_counter: Counter[str] = Counter()
    rows_with_misses = 0
    for row in rows:
        row_has_review = False
        row_has_miss = False
        for field in MISSED_FIELDS:
            values = split_semicolon_values(row.get(field))
            if values:
                row_has_review = True
                row_has_miss = True
                missed_counter[field] += len(values)
        notes = str(row.get("file_annotation_notes", "")).strip()
        status = str(row.get("annotation_status", "")).strip().lower()
        if row_has_miss:
            rows_with_misses += 1
        if row_has_review or notes or status == "done":
            reviewed_count += 1

    return {
        "row_count": len(rows),
        "reviewed_count": reviewed_count,
        "rows_with_missed_artifacts": rows_with_misses,
        "missed_artifact_counts": dict(sorted(missed_counter.items())),
    }


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Score manual validation annotations for ai_supply_chain")
    parser.add_argument(
        "--validation-dir",
        default="ai_supply_chain/paper/data/validation_sample",
        help="Directory containing positive_candidates and file_slices CSV/JSONL files",
    )
    parser.add_argument(
        "--output",
        default="ai_supply_chain/paper/data/validation_sample/annotation_summary.json",
        help="Output JSON path for scored annotation metrics",
    )
    return parser


def resolve_input_path(base: Path, stem: str) -> Path:
    csv_path = base / f"{stem}.csv"
    if csv_path.exists():
        return csv_path
    return base / f"{stem}.jsonl"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    validation_dir = Path(args.validation_dir)
    positive_rows = load_rows(resolve_input_path(validation_dir, "positive_candidates"))
    file_rows = load_rows(resolve_input_path(validation_dir, "file_slices"))

    payload = {
        "validation_dir": str(validation_dir),
        "positive_candidates": score_positive_candidates(positive_rows),
        "file_slices": score_file_slices(file_rows),
    }
    write_json(Path(args.output), payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
