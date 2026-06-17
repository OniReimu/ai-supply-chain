#!/usr/bin/env python3
"""Prepare stratified validation samples from derived ai_supply_chain outputs."""

from __future__ import annotations

import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fieldnames: list[str] = []
    seen: set[str] = set()
    for row in rows:
        for key in row.keys():
            if key in seen:
                continue
            seen.add(key)
            fieldnames.append(key)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def sample_validation_candidates(
    candidates: list[dict[str, Any]],
    per_type: int,
    seed: int,
) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in candidates:
        buckets[row.get("target_type", "unknown")].append(row)

    sampled: list[dict[str, Any]] = []
    for target_type in sorted(buckets):
        rows = list(buckets[target_type])
        rng.shuffle(rows)
        for row in rows[:per_type]:
            sampled.append(
                {
                    **row,
                    "sample_bucket": "positive_candidate",
                    "sample_target_type": target_type,
                    "sample_seed": seed,
                }
            )
    return sampled


def sample_validation_file_rows(
    file_rows: list[dict[str, Any]],
    sample_size: int,
    seed: int,
) -> list[dict[str, Any]]:
    if sample_size <= 0 or not file_rows:
        return []
    rng = random.Random(seed)
    rows = list(file_rows)
    rng.shuffle(rows)
    sampled = rows[:sample_size]
    return [
        {
            **row,
            "sample_bucket": "file_slice",
            "sample_seed": seed,
        }
        for row in sampled
    ]


def build_manifest(
    candidate_rows: list[dict[str, Any]],
    file_rows: list[dict[str, Any]],
    per_type: int,
    file_sample_size: int,
    seed: int,
) -> dict[str, Any]:
    candidate_counter = Counter(row.get("target_type", "unknown") for row in candidate_rows)
    repo_counter = Counter(row.get("repo_full_name", "unknown") for row in candidate_rows)
    file_repo_counter = Counter(row.get("repo_full_name", "unknown") for row in file_rows)
    return {
        "seed": seed,
        "positive_candidate_count": len(candidate_rows),
        "file_slice_count": len(file_rows),
        "per_type_limit": per_type,
        "file_sample_size": file_sample_size,
        "positive_candidates_by_target_type": dict(sorted(candidate_counter.items())),
        "top_repos_in_positive_sample": repo_counter.most_common(15),
        "top_repos_in_file_sample": file_repo_counter.most_common(15),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Prepare validation samples for ai_supply_chain")
    parser.add_argument(
        "--derived-dir",
        default="ai_supply_chain/paper/data/derived",
        help="Directory containing validation_candidates.jsonl and validation_file_rows.jsonl",
    )
    parser.add_argument(
        "--output-dir",
        default="ai_supply_chain/paper/data/validation_sample",
        help="Directory for sampled validation artifacts",
    )
    parser.add_argument(
        "--per-type",
        type=int,
        default=25,
        help="Maximum number of positive candidates to sample per target type",
    )
    parser.add_argument(
        "--file-sample-size",
        type=int,
        default=50,
        help="Maximum number of file rows to sample for slice-level review",
    )
    parser.add_argument("--seed", type=int, default=7)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    derived_dir = Path(args.derived_dir)
    output_dir = Path(args.output_dir)

    candidates = load_jsonl(derived_dir / "validation_candidates.jsonl")
    file_rows = load_jsonl(derived_dir / "validation_file_rows.jsonl")

    sampled_candidates = sample_validation_candidates(
        candidates=candidates,
        per_type=args.per_type,
        seed=args.seed,
    )
    sampled_file_rows = sample_validation_file_rows(
        file_rows=file_rows,
        sample_size=args.file_sample_size,
        seed=args.seed,
    )
    manifest = build_manifest(
        candidate_rows=sampled_candidates,
        file_rows=sampled_file_rows,
        per_type=args.per_type,
        file_sample_size=args.file_sample_size,
        seed=args.seed,
    )

    write_json(output_dir / "manifest.json", manifest)
    write_jsonl(output_dir / "positive_candidates.jsonl", sampled_candidates)
    write_jsonl(output_dir / "file_slices.jsonl", sampled_file_rows)
    write_csv(output_dir / "positive_candidates.csv", sampled_candidates)
    write_csv(output_dir / "file_slices.csv", sampled_file_rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
