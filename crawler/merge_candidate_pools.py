#!/usr/bin/env python3
"""Merge multiple candidate pools into one deduplicated repository list."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Merge GitHub and Firecrawl candidate pools")
    parser.add_argument(
        "--pool",
        action="append",
        required=True,
        help="Named pool input in the format name=path/to/candidates.jsonl (repeatable)",
    )
    parser.add_argument("--output", required=True, help="Merged candidate pool output JSONL")
    parser.add_argument("--summary-output", required=True, help="Summary JSON output path")
    return parser.parse_args()


def parse_pool_arg(value: str) -> tuple[str, Path]:
    if "=" not in value:
        raise ValueError(f"Invalid --pool value: {value}. Expected name=path")
    name, path = value.split("=", 1)
    if not name.strip():
        raise ValueError(f"Invalid pool name in --pool value: {value}")
    return name.strip(), Path(path)


def main() -> int:
    args = parse_args()
    collected_at = datetime.now(timezone.utc).isoformat()

    merged: dict[str, dict[str, Any]] = {}
    source_counter: Counter[str] = Counter()
    source_stratum_counter: defaultdict[str, Counter[str]] = defaultdict(Counter)
    pool_details: list[dict[str, Any]] = []

    for pool_arg in args.pool:
        pool_name, pool_path = parse_pool_arg(pool_arg)
        rows = read_jsonl(pool_path)
        pool_details.append({"name": pool_name, "path": pool_path.as_posix(), "row_count": len(rows)})
        source_counter[pool_name] += len(rows)

        for row in rows:
            full_name = row["full_name"]
            if full_name not in merged:
                merged[full_name] = dict(row)
                merged[full_name]["source_pools"] = [pool_name]
                merged[full_name]["merged_at"] = collected_at
            else:
                current = merged[full_name]
                current_sources = set(current.get("source_pools", []))
                current_sources.add(pool_name)
                current["source_pools"] = sorted(current_sources)

                # Keep the richer metadata record when available.
                current_stars = int(current.get("stargazers_count") or 0)
                incoming_stars = int(row.get("stargazers_count") or 0)
                if incoming_stars > current_stars:
                    keep_sources = current["source_pools"]
                    merged[full_name] = dict(row)
                    merged[full_name]["source_pools"] = keep_sources
                    merged[full_name]["merged_at"] = collected_at

            for stratum in row.get("source_strata", []):
                source_stratum_counter[pool_name][stratum] += 1

    merged_rows = sorted(
        merged.values(),
        key=lambda row: (-int(row.get("stargazers_count") or 0), row["full_name"]),
    )
    write_jsonl(Path(args.output), merged_rows)

    summary = {
        "merged_at": collected_at,
        "input_pools": pool_details,
        "input_total_count": sum(item["row_count"] for item in pool_details),
        "merged_total_count": len(merged_rows),
        "source_pool_counts": dict(sorted(source_counter.items())),
        "multi_source_repo_count": sum(1 for row in merged_rows if len(row.get("source_pools", [])) > 1),
        "source_stratum_counts": {
            pool_name: dict(sorted(counter.items()))
            for pool_name, counter in sorted(source_stratum_counter.items())
        },
    }
    write_json(Path(args.summary_output), summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
